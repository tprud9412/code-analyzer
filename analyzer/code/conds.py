"""함수 하나의 구문 나무를 언어에 상관없이 같은 모양으로 꺼낸다: 무엇을 견주는가 · 무엇을 넣는가 · 무엇을 부르는가 · 어떤 조건에서 그 자리에 이르는가.

어떤 자리에 이르려면 맞아야 하는 조건(needs)은 둘이다.
  감싼 조건       if (paid) { order.complete(); }          → paid 가 참
  먼저 나가는 것   if (amount != order.total) return;       → amount != order.total 이 거짓
                  throw_unless($paid, …) · assert paid · return unless paid

값은 '보내는 쪽이 골랐는가'(picks)만 본다. 요청에 실려 온 번호로 찾아낸 기록은 고른 값이 아니다: order = find(req.orderId) 의 order.total 은 서버의 값이다.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import OrderedDict
from typing import NamedTuple

from ..common import read_raw, to_utf8
from . import bangs, each
from .abuse import words_of
from .anon import _ASSIGN, _BINARY, _BLOCKS, _CALL, _CASE, _CLASS, _DEFINE, _IF, _LAMBDA, _LOOP, _MEMBER, _INDEX, _NAME, _NEW, _NOT, _QUIET, _RETURN, _STRING, _SWITCH, _THIN, _THROWS, _TRY, Run, text
from .reqread import _PACKAGE, asked, chains, family, named, pulled
from .tries import _split

_ELIF = {"elif_clause", "elsif", "else_if_clause"}
_FUNCS = _LAMBDA | _DEFINE
_REST = ("else", "switch_default", "default_statement", "default_case")
_TOPS = {"program", "module", "source_file"}
_WRAP = _BLOCKS | _TOPS | _CASE | {"lambda_literal", "else_clause", "else", "then", "colon_block", "try_statement", "with_statement", "begin", "synchronized_statement", "using_statement", "lock_statement", "control_structure_body", "begin_block", "statement_list"}          # lambda_literal: Kotlin 의 람다에는 문장이 바로 들어 있다
_STOPS = frozenset(("exit", "die", "abort", "wp_die", "halt", "panic", "fatal", "fatalf", "fail", "raise", "wp_send_json_error", "error_exit", "throwexception"))
_UNLESS = frozenset(("throw_unless", "abort_unless", "require", "requires", "assert", "invariant", "checkargument", "checkstate", "istrue", "ensure", "precondition", "asserttrue", "check", "ok", "must", "requiretrue", "verify_true"))          # 거짓이면 멈춘다
_WHEN = frozenset(("throw_if", "abort_if", "isfalse", "assertfalse", "failif", "throwif"))                          # 참이면 멈춘다
_SAY = {"===": "==", "!==": "!=", "<>": "!=", "is": "==", "is not": "!=", "eq": "==", "ne": "!=", "eql?": "=="}
_CMP = frozenset(("==", "===", "!=", "!==", "<", ">", "<=", ">=", "<=>", "<>", "in", "not in", "is", "is not"))
# 견주는 부르기 → 무엇으로 읽는가. "" 은 크기 비교인지 같은지 모른다
_CMP_CALL = {**dict.fromkeys(("equals", "equalsignorecase", "isequal", "isequalto", "equal", "eql?", "hash_equals", "compare_digest", "secure_compare", "timingsafeequal", "constanttimecompare", "fixedtimeequals", "strcmp", "strcasecmp", "equalfold", "assertequals", "same", "eq", "issame",
                              "isequalbycomparingto", "contentequals", "areequal"), "=="),
             **dict.fromkeys(("ne", "neq", "notequal", "notequals", "assertnotequals"), "!="), **dict.fromkeys(("compareto", "compare", "cmp", "bccomp", "comparedto", "bigcmp"), ""),          # 0 과 견주는 자리는 _binary 가 a < b 로 푼다
             **dict.fromkeys(("lt", "islessthan", "lessthan", "less", "isbefore"), "<"), **dict.fromkeys(("gt", "isgreaterthan", "greaterthan", "greater", "isafter"), ">"),
             **dict.fromkeys(("lte", "islessthanorequalto", "lessthanorequal", "lessorequal"), "<="), **dict.fromkeys(("gte", "isgreaterthanorequalto", "greaterthanorequal", "greaterorequal", "covers", "isgreaterorequal"), ">=")}
_SIGN_CALL = frozenset(("ispositive", "isnegative", "signum", "iszero", "isnegativeorzero", "ispositiveorzero", "isneg", "ispos", "isnonnegative", "sign", "positive?", "negative?", "zero?"))
# 값을 바꾸지 않거나 모양만 바꾸는 부르기: 고른 값은 그대로 고른 값이다
_SAME = frozenset(("int", "float", "double", "long", "number", "parseint", "parsefloat", "parsedouble", "parselong", "intval", "floatval", "bigdecimal", "biginteger", "bigint", "valueof", "decimal", "todecimal", "todouble", "toint32", "toint64", "tosingle", "round", "ceil", "floor", "trunc",
                   "tofixed", "toprecision", "trim", "strip", "str", "string", "tostring", "strval", "to_i", "to_f", "to_d", "to_s", "to_r", "tolong", "toint", "tobigdecimal", "tobiginteger", "bignumber", "parseunits", "parseether", "towei", "to_wei", "number_format", "abs", "max", "min",
                   "atoi", "parseuint", "newfromstring", "newfromfloat", "newfromint", "setstring", "setscale", "from", "of", "quantize", "money", "bn", "tobn", "escape", "sanitize_text_field", "wc_format_decimal", "absint", "stripslashes", "htmlspecialchars", "lower", "upper",
                   "tolowercase", "touppercase", "replace", "getvalue", "value", "asint", "aslong", "asdouble", "astext", "asdecimal", "unsafecast", "default", "coalesce", "orelse", "orelsethrow", "tonumber", "unformat", "num", "tonum", "clean",
                   "filter_var", "strip_tags", "addslashes", "htmlentities", "html_entity_decode", "urldecode", "rawurldecode", "mysqli_real_escape_string", "mysql_real_escape_string", "real_escape_string", "sanitize_key", "sanitize_textarea_field", "wp_unslash", "wc_clean",
                   "decodeuricomponent", "unquote", "queryunescape", "ofnullable", "trimspace"))
_ARITH = frozenset(("+", "-", "*", "/", "%", "**", "||", "&&", "??", "or", "and", "?:", "."))
_GROW = frozenset(("multiply", "add", "subtract", "divide", "plus", "minus", "times", "mul", "div", "sub", "bcmul", "bcadd", "bcsub", "bcdiv", "movepointright", "movepointleft"))
# 하나씩 더해 하나로 만드는 부르기: items.reduce((s, it) => s + it.price * it.qty, 0) · sum(i["price"] for i in items)
_SUMS = frozenset(("reduce", "reduceright", "sum", "fsum", "sumof", "sumby", "sum_by", "aggregate", "inject", "fold", "foldleft", "average", "avg", "array_reduce", "array_sum"))
_MONEY = frozenset(("price", "prices", "unitprice", "amount", "amounts", "amt", "total", "totals", "subtotal", "cost", "fee", "금액"))
_COUNTS = frozenset(("quantity", "qty", "count", "cnt", "units", "shares", "수량"))
_LIFT = {"await_expression", "await", "parenthesized_expression", "cast_expression", "as_expression", "satisfies_expression", "non_null_expression", "argument", "value_argument", "expression_list", "type_conversion_expression", "error_suppression_expression"}
_PAIR = {"pair", "keyword_argument", "array_element_initializer", "keyed_element"}
_PUTS = _ASSIGN | {"augmented_assignment"}                   # 파이썬의 a += b
_STEP = {"update_expression", "postfix_unary_expression", "prefix_unary_expression", "inc_statement", "dec_statement", "unary_expression", "postfix_expression", "prefix_expression"}


class Cmp(NamedTuple):
    """견주기 하나. 크기를 견주는지 모르는 부르기는 op 가 빈 글이다"""
    left: str
    op: str
    right: str
    line: int
    node: object


class Put(NamedTuple):
    """넣기: a.b = 값, {b: 값}, b=값"""
    to: str
    value: str
    line: int
    node: object
    val: object
    pair: bool


class Call(NamedTuple):
    name: str
    recv: str
    args: list
    line: int
    node: object
    nodes: list


class Need(NamedTuple):
    """그 자리에 이르려면 text 가 want 여야 한다"""
    text: str
    want: bool
    line: int
    node: object
    arm: bool = False                                        # 갈래(case)의 조건이다: node 는 견주는 값


def terms(s: str) -> set:
    """식에 나오는 낱말들: $data['order_amount'] → {data, order, amount, orderamount}"""
    out = set()
    for t in _split(s[:2000]):
        if t[0].isalpha() or t[0] in "_$":
            out |= words_of(t.strip("$"))
    return out


def head_of(name: str) -> str:
    """이름의 첫 낱말: lockOrder · LockOrder · lock_order → lock"""
    s = name.lstrip("_$")
    for i in range(1, len(s)):
        if not s[i].isalnum() or s[i].isupper() and not s[i - 1].isupper():
            return s[:i].lower()
    return s.lower()


def literal(s: str) -> bool:
    """수나 글자 하나인가: 0 · 'paid' · null · BigDecimal.ZERO"""
    s = s.strip().strip("()").strip()
    low = s.lower()
    return not s or s[0].isdigit() or s[0] == "-" and s[1:2].isdigit() or s[0] in "\"'`:" and s.count(s[0]) <= 2 or low in ("null", "none", "nil", "undefined", "true", "false", "nan", "infinity") or low.endswith((".zero", ".one", ".maxvalue", ".max_value"))


_SAYS = frozenset(("render", "head", "redirect_to", "redirect_back", "respond_with", "send_data"))          # 레일스에서 답을 정하는 말


def _spilled(n):
    """b is null || b.OwnerId != me 를 파서는 b is (null || b.OwnerId != me) 로 묶는다 → 뒤의 조건까지 든 식"""
    p = n.named_children[-1] if n.named_children else n
    while p.type in ("negated_pattern", "constant_pattern") and p.named_child_count == 1:
        p = p.named_children[0]
    return p if p.type == "binary_expression" else None


def _asked_null(n):
    """그렇게 묶인 식의 맨 앞 null → 그것을 물은 b is null"""
    while n.parent is not None and n.parent.type in ("binary_expression", "constant_pattern", "negated_pattern"):
        n = n.parent
    up = n.parent
    return up if up is not None and up.type == "is_pattern_expression" and n.type != "null_literal" else None


class Body:
    """함수 하나를 읽은 것"""

    def __init__(self, fn: dict, node, src: bytes):
        self.fn, self.node, self.src, self.fam = fn, node, src, family(fn["lang"])
        self.run = Run(None, fn, src, self.fam, "help")       # 부르기를 이름·받는 쪽·인자로 나누는 것만 빌려 쓴다
        self.steps = []                                       # x++ · --x [(마디, 1 이나 -1)]
        self.cmps, self.puts, self.calls, self.rets, self.turns = [], [], [], [], []          # turns: 반복문 [(하나를 담는 이름들, 묶음 마디)]
        self.by = {}                                          # 마디 → 부르기
        self.notes, self._code = [], None                     # 주석들 · 주석을 지운 글
        self._left, self._way, self._walked = {}, {}, {}      # 한 번 푼 답: 자동으로 만든 함수에는 문장이 수천 개라 물을 때마다 풀면 파일 하나에 1분이 넘는다
        self._read()

    def t(self, n) -> str:
        return text(n, self.src) if n is not None else ""

    def line(self, n) -> int:
        return n.start_point[0] + 1

    def code(self, at: int = 0) -> str:
        """이 함수의 글에서 주석을 지운 것 (at 바이트부터). 주석에 적은 말을 코드로 읽지 않게 한다"""
        a = self.node.start_byte
        if self._code is None:
            s = bytearray(self.src[a:self.node.end_byte])
            for n in self.notes:
                s[n.start_byte - a:n.end_byte - a] = b" " * (n.end_byte - n.start_byte)
            self._code = bytes(s)
        return self._code[max(0, at - a):].decode("utf-8", "replace")

    def _read(self) -> None:
        whole = self.fn["kind"] == "file"
        stack = [self.node]
        while stack:
            n = stack.pop()
            t = n.type
            if n is not self.node and (t in _DEFINE or t in _CLASS or whole and t in _LAMBDA and self.fam != "php"):
                continue                                      # 안에 따로 선언한 함수는 그 함수의 것이다
            if t in _CALL or t in _NEW:
                self._call(n)
            elif t in _BINARY:
                self._binary(n)
            elif t in _PUTS:
                self._assign(n)
            elif t in _PAIR:
                self._pair(n)
            elif t in _RETURN:
                self.rets.append(n)
            elif "comment" in t or t == "expression_statement" and self.fam == "python" and n.named_child_count == 1 and n.named_children[0].type == "string":
                self.notes.append(n)
            elif t in _STEP:
                s = self.t(n) if n.end_byte - n.start_byte < 200 else ""
                if s.endswith(("++", "--")) or s.startswith(("++", "--")):
                    self.steps.append((n, 1 if "++" in s else -1))
            elif t.startswith("for") or t == "enhanced_for_statement":
                if (got := each.turn(n, self.fam)) is not None and got[1] is not None:
                    left = got[0]
                    if self.fam == "go":                     # for i, line := range lines 의 앞쪽은 순서 번호다
                        left = left.named_children[1] if left.type == "expression_list" and left.named_child_count > 1 else None
                    self.turns.append((each.names_in(left, self.src) if left is not None else [], got[1]))
            stack.extend(reversed(n.named_children))

    def _call(self, n) -> None:
        if n.type in _NEW:
            f = n.child_by_field_name
            who = f("constructor") or f("type") or next((c for c in n.named_children if c.type not in _QUIET and "argument" not in c.type), None)
            got = f("arguments") or next((c for c in n.named_children if "argument" in c.type), None)
            nodes = [c for c in got.named_children if c.type not in _QUIET] if got is not None else []
            name, recv = self.t(who).split("<")[0].split(".")[-1].split("\\")[-1], "new"
        else:
            name, r, nodes, _ = self.run._parts(n)
            recv = self.t(r)
            if self.fam == "ruby" and (box := n.child_by_field_name("arguments")) is not None and any(x.type == "simple_symbol" for x in box.named_children):          # increment!(:points, amount)
                nodes = [x for x in box.named_children if "comment" not in x.type] + [x for x in nodes if x.parent is None or x.parent.id != box.id]
        nodes = [a.named_children[0] if a.type in ("argument", "value_argument") and a.named_child_count == 1 else a for a in nodes]          # PHP · C# · Kotlin 은 인자를 한 겹 더 싼다
        c = Call(name, recv, [self.t(a) for a in nodes], self.line(n), n, nodes)
        self.calls.append(c)
        self.by[n.id] = c
        low = name.lower()
        if low.endswith("$default"):                         # 되짚은 코틀린의 기본 인자: equals$default(a, b, false, 2, null)
            low, nodes = low[:-8], nodes[:-2]
        if self.fam == "php" and low in ("is", "isnot") and recv and len(nodes) == 1 and nodes[0].type in _NAME | _MEMBER | _CALL:          # $request->user()->is($letter->author)
            self.cmps.append(Cmp(recv, "==" if low == "is" else "!=", c.args[0], c.line, n))
        if low in _CMP_CALL and recv != "new":
            if recv and len(nodes) == 1:
                self.cmps.append(Cmp(recv, _CMP_CALL[low], c.args[0], c.line, n))
            elif len(nodes) in (2, 3):
                self.cmps.append(Cmp(c.args[0], _CMP_CALL[low], c.args[1], c.line, n))
        elif low in _SIGN_CALL and (recv or nodes):
            self.cmps.append(Cmp(recv if not nodes else c.args[0], "", "0", c.line, n))
        elif len(nodes) == 1 and recv != "new" and name[:3] in ("set", "Set") and name[3:4].isupper():          # wallet.setBalance(x) 도 넣기다
            self.puts.append(Put((recv + "." if recv else "") + name[3].lower() + name[4:], c.args[0], c.line, n, nodes[0], False))

    def two(self, n) -> tuple:
        """a 연산자 b → (a, 연산자, b)"""
        f = n.child_by_field_name
        a, b, o = f("left"), f("right"), f("operator") or f("operators")
        if a is None or b is None:
            kids = n.named_children
            if len(kids) < 2:
                return None, "", None
            a, b = kids[0], kids[1]
        if o is not None:
            return a, self.t(o), b
        said = " ".join(self.src[a.end_byte:b.start_byte].decode("utf-8", "replace").split())
        return a, said, b

    def _binary(self, n) -> None:
        a, op, b = self.two(n)
        if a is None or op not in _CMP:
            return
        x, y = self.t(a), self.t(b)
        while a.type in _LIFT and a.named_child_count == 1:
            a = a.named_children[0]
        if a.type in _CALL and y.strip() in ("0", "1", "-1"):          # a.compareTo(b) < 0 은 a < b 다
            name, recv, args, _ = self.run._parts(a)
            if _CMP_CALL.get(name.lower()) == "" or name.lower() in ("strcmp", "strcasecmp"):
                if recv is not None and len(args) == 1:
                    x, y = self.t(recv), self.t(args[0])
                elif len(args) in (2, 3):
                    x, y = self.t(args[0]), self.t(args[1])
        self.cmps.append(Cmp(x, _SAY.get(op, op), y, self.line(n), n))

    def _assign(self, n) -> None:
        f = n.child_by_field_name
        a, b = f("left") or f("name") or f("pattern"), f("right") or f("value")
        if a is None or b is None:                           # Kotlin: val x: T = … · C#: x = …
            kids = [c for c in n.named_children if c.type not in _QUIET]
            if len(kids) < 2 or n.type == "variable_declarator" and self.fam == "js":
                return
            a, b = a or kids[0], kids[-1]
        if a.type in ("expression_list", "pattern_list", "tuple_pattern") and b.type == "expression_list" and a.named_child_count == b.named_child_count:          # a, b := x, y
            for x, y in zip(a.named_children, b.named_children):
                self.puts.append(Put(self.t(x), self.t(y), self.line(n), n, y, False))
            return
        if b.type == "equals_value_clause" and b.named_children:
            b = b.named_children[-1]
        self.puts.append(Put(self.t(a), self.t(b), self.line(n), n, b, False))

    def _pair(self, n) -> None:
        f = n.child_by_field_name
        k, v = f("key") or f("name"), f("value")
        if k is None or v is None:
            kids = n.named_children
            if len(kids) != 2:
                return
            k, v = kids
        self.puts.append(Put(self.t(k).strip("\"'`:[] "), self.t(v), self.line(n), n, v, True))

    # ------------------------------------------------------------------ 떠나는 자리
    def leaves(self, n) -> str:
        """여기로 들어가면 반드시 떠나는가 → throw · return · stop · skip(다음 바퀴로) · 빈 글(이어서 간다)"""
        if n is None:
            return ""
        got = self._left.get(n.id)
        if got is None:
            got = self._left[n.id] = self._leaves(n)
        return got

    def _leaves(self, n) -> str:
        t = n.type
        if t in _THROWS:
            return "throw"
        if t in _RETURN:
            return "return"
        if t in ("continue_statement", "break_statement", "next", "break", "redo", "continue_expression", "break_expression", "jump_expression"):
            return "skip"
        if t in ("exit_statement",):
            return "stop"
        if t in _FUNCS or t in _LOOP or t in _SWITCH:
            return ""
        if t in _CALL:
            name = self.run._parts(n)[0].lower()
            return "throw" if name == "raise" and self.fam == "ruby" else "stop" if name in _STOPS else ""
        if t == "identifier" and self.fam == "ruby" and self.t(n) in ("raise", "next"):
            return "throw"
        if t == "binary" and self.fam == "ruby":            # render(…) and return
            a, op, z = self.two(n)
            return self.leaves(z) if op in ("and", "&&") and a is not None and a.type in _CALL and self.run._parts(a)[0] in _SAYS else ""
        if t in _IF or t in _ELIF:
            _, yes, no = self.split(n)
            a = self.leaves(yes)
            return a if a and no and all(self.leaves(x) for x in no) and (no[-1].type not in _ELIF) else ""
        if t in _TRY:
            b = n.child_by_field_name("body") or next((c for c in n.named_children if c.type in _BLOCKS), None)
            return self.leaves(b)
        if t in _WRAP or t in _THIN or t == "expression_statement":
            return next((x for c in n.named_children if (x := self.leaves(c))), "")
        return ""

    def split(self, n) -> tuple:
        """조건문 → (조건, 맞을 때, [아닐 때 …])"""
        f = n.child_by_field_name
        cond, yes = f("condition"), f("consequence") or f("body")
        alts = [c for i, c in enumerate(n.children) if n.field_name_for_child(i) == "alternative"]
        if n.type == "conditional_expression" and self.fam == "python" and len(n.named_children) == 3:
            yes, cond, alts = n.named_children[0], n.named_children[1], [n.named_children[2]]
        elif yes is None and self.fam in ("java", "kotlin"):          # Kotlin: 필드 이름 없이 차례로 적힌다
            rest = [c for c in n.named_children if cond is not None and c.id != cond.id and c.type not in _QUIET]
            yes, alts = rest[0] if rest else None, rest[1:]
        return cond, yes, alts

    def holds(self, x, leaf):
        """식의 참거짓 (모르면 None). leaf(마디) 가 아는 것만 넣는다"""
        while x is not None and x.type in ("parenthesized_expression", "condition_clause", "then", "await_expression", "await", "expression_statement", "value_argument", "argument") and x.named_child_count == 1 and leaf(x) is None:
            x = x.named_children[0]
        if x is None:
            return None
        v = leaf(x)
        if v is not None:
            return v
        if x.type in _NOT and x.named_children and self.t(x).lstrip().startswith(("!", "not ")):
            v = self.holds(x.named_children[-1], leaf)
            return None if v is None else not v
        if x.type in _BINARY:
            a, op, z = self.two(x)
            if a is not None and op in ("&&", "and", "||", "or"):
                stop = op in ("||", "or")
                vs = [self.holds(y, leaf) for y in (a, z)]
                return stop if stop in vs else None if None in vs else not stop
        c = self.by.get(x.id)
        if c is not None and c.name.lower() in ("bool", "boolean") and len(c.nodes) == 1:
            return self.holds(c.nodes[0], leaf)
        return None

    # ------------------------------------------------------------------ 그 자리에 이르는 조건
    def _need(self, n, want: bool) -> list:
        """조건 하나를 잘게: a && b 가 참이면 a 도 b 도 참이다. !a 가 참이면 a 는 거짓이다"""
        while n is not None and n.type in ("parenthesized_expression", "condition_clause", "then") and n.named_child_count == 1:
            n = n.named_children[0]
        if n is None:
            return []
        if n.type == "is_pattern_expression" and (x := _spilled(n)) is not None:
            n = x
        elif n.type == "null_literal" and (up := _asked_null(n)) is not None:
            return [Need(f"{self.t(up.named_children[0])} is {'not ' if up.named_children[-1].type == 'negated_pattern' else ''}null", want, self.line(n), n)]
        if n.type in _NOT and (kid := n.child_by_field_name("argument") or n.child_by_field_name("operand") or (n.named_children[-1] if n.named_children else None)) is not None and self.t(n).lstrip()[:3].strip() and self.t(n).lstrip().startswith(("!", "not ")):
            return self._need(kid, not want)
        if n.type in _BINARY:
            a, op, b = self.two(n)
            if a is not None and (op in ("&&", "and") and want or op in ("||", "or") and not want):
                return self._need(a, want) + self._need(b, want)
        return [Need(self.t(n), want, self.line(n), n)]

    def guard(self, s) -> list:
        """이 문장을 지나왔다면 맞은 조건들"""
        while s.type in ("expression_statement", "parenthesized_statements") and s.named_child_count == 1:
            s = s.named_children[0]
        t = s.type
        if t in _SWITCH:
            return self._after(s)
        if t in _IF:
            cond, yes, no = self.split(s)
            if cond is None:
                return []
            flip, a, b = "unless" in t, self.leaves(yes), bool(no) and all(self.leaves(x) for x in no)
            if a and not b:
                out = self._need(cond, flip)
                for x in no:                                 # elif 가지도 떠나면 그 조건도 거짓이다
                    if x.type in _ELIF and self.leaves(self.split(x)[1]):
                        out += self._need(self.split(x)[0], False)
                    elif x.type == "else_clause" and len(x.named_children) == 1 or x.type in _IF:
                        out += self.guard(x.named_children[0] if x.type == "else_clause" else x)
                return out
            return self._need(cond, not flip) if b and not a else []
        if t == "assert_statement" and s.named_children:
            return self._need(s.named_children[0], True)
        if t in _CALL:
            c = self.by.get(s.id)
            if c is not None and c.nodes:
                low = c.name.lower()
                if low in _UNLESS:
                    return self._need(c.nodes[0], True)
                if low in _WHEN:
                    return self._need(c.nodes[0], False)
            elif c is not None and c.recv and self.fam == "kotlin":
                return []
            if s.named_children and s.named_children[0].type in _CALL and self.fam in ("java", "kotlin"):          # Kotlin: require(x > 0) { "…" }
                return self.guard(s.named_children[0])
        if t in _TRY:
            b = s.child_by_field_name("body") or next((c for c in s.named_children if c.type in _BLOCKS), None)
            rest = [c for c in s.named_children if "catch" in c.type or "except" in c.type or "rescue" in c.type]
            if b is not None and all(self.leaves(next((x for x in reversed(c.named_children)), None)) for c in rest):
                return [x for c in b.named_children for x in self.guard(c)]
        return []

    def needs(self, n) -> list:
        """이 자리에 이르려면 맞아야 하는 조건들"""
        path, child, at = [], n, n.parent
        while child.id not in self._way and at is not None and child.id != self.node.id:
            path.append((child, at))
            child, at = at, at.parent
        got = self._way.get(child.id, ())
        for child, at in reversed(path):
            own = self._step(child, at)
            got = self._way[child.id] = (*own, *got) if own else got
        return list(got)

    def _step(self, child, at) -> list:
        """at 바로 아래의 child 에 이르려면 at 에서 맞아야 하는 조건들"""
        out, t = [], at.type
        if t in _IF or t in _ELIF:
            cond, yes, no = self.split(at)
            if cond is not None and not _in(child, cond):
                flip = "unless" in t
                if yes is not None and _in(child, yes):
                    out += self._need(cond, not flip)
                elif child.start_byte > cond.start_byte:              # if err := f(); err != nil { … } 의 f() 는 조건보다 먼저 돈다
                    out += self._need(cond, flip)
                    for x in no:
                        if _in(child, x):
                            break
                        if x.type in _ELIF:
                            out += self._need(self.split(x)[0], False)
        elif t in _BINARY:
            a, op, b = self.two(at)
            if a is not None and op in ("&&", "and", "||", "or") and _in(child, b):
                out += self._need(a, op in ("&&", "and"))
        elif t in _CASE:
            out += self._case(at)
        elif t in _LOOP and "while" in t and (c := at.child_by_field_name("condition")) is not None and not _in(child, c):
            out += self._need(c, True)
        if t in _WRAP:                                       # 앞에 적은 문장들을 지나왔다. 본 데까지 적어 두고 이어서 본다
            had = self._walked.setdefault(at.id, [None, 0, []])
            if had[0] is None:
                had[0] = at.named_children
            while had[1] < len(had[0]) and (s := had[0][had[1]]).start_byte < child.start_byte:
                if needs := self.guard(s):
                    had[2].append((s.start_byte, needs))
                had[1] += 1
            out += [x for a, needs in had[2] if a < child.start_byte for x in needs]
        return out

    def _case(self, at) -> list:
        """갈래 하나: switch (status) { case 'paid': … } → status == 'paid'"""
        sw = at.parent
        while sw is not None and sw.type not in _SWITCH:
            sw = sw.parent
        if sw is None:
            return []
        on, free = self._subject(sw)
        if free:                                             # switch { case used >= max: … }: 갈래마다 조건을 적는다. 앞 갈래들은 맞지 않았다
            return [n for x in [*(c for c in at.parent.named_children if c.type in _CASE and c.start_byte < at.start_byte), at] for n in self._arm(x, on, free, x.id == at.id)]
        return self._arm(at, on, free, True) or ([Need(f"{self.t(on).strip('()')} 의 나머지", True, self.line(at), on, True)] if on is not None else [])

    def _subject(self, sw) -> tuple:
        """(견주는 값, 값 없이 갈래마다 조건을 적었는가)"""
        tag = sw.child_by_field_name("value") or sw.child_by_field_name("condition") or sw.child_by_field_name("subject")
        free = tag is not None and self.t(tag).strip("() ") == "true" or tag is None and sw.type in ("expression_switch_statement", "when_expression") and not any(c.type == "when_subject" for c in sw.named_children)
        return tag or next((c for c in sw.named_children if c.type not in _CASE and c.type not in _BLOCKS and "body" not in c.type), None), free

    def _arm(self, at, on, free: bool, want: bool) -> list:
        """그 갈래에 적은 조건. 나머지 갈래(default)면 빈 목록"""
        by = at.child_by_field_name("value") or at.child_by_field_name("pattern") or at.child_by_field_name("condition") or (at.named_children[0] if at.named_child_count > bool(free) and at.type not in _REST else None)
        while free and by is not None and by.type in ("expression_list", "when_condition") and by.named_child_count == 1:
            by = by.named_children[0]
        said = self.t(by) if by is not None and by.start_point[0] - at.start_point[0] < 3 and not by.type.endswith("_statement") and by.type not in _BLOCKS else ""
        if not said or said in ("_", "default", "else") or on is None and not free or len(said) >= 200 and not free:
            return []
        return self._need(by, want) if free else [Need(f"{self.t(on).strip('()')} == {said}", want, self.line(at), on, True)]

    def _after(self, sw) -> list:
        """갈래 묶음을 지나왔다면: switch (status) { case 'USED': return … } 뒤에서는 status 가 USED 가 아니다"""
        (on, free), box, out = self._subject(sw), sw, []
        if not any(c.type in _CASE for c in box.named_children):
            box = next((c for c in sw.named_children if any(k.type in _CASE for k in c.named_children)), sw)
        arms = [c for c in box.named_children if c.type in _CASE and (c.type != "else" or self.fam == "ruby")]
        ends, stay = [self._ends(arms, i) for i in range(len(arms))], []
        for arm, end in zip(arms, ends):
            if not (own := self._arm(arm, on, free, False)):
                if end and len(stay) == 1:                   # 나머지는 모두 떠난다: 남은 갈래 하나에 맞은 것이다
                    out += self._arm(stay[0], on, free, True)
            elif end:
                out += own if not (free and stay) else []    # 앞 갈래에 맞아 지나왔으면 이 조건은 보지도 않았다
            else:
                stay.append(arm)
        return out

    def _ends(self, arms: list, i: int) -> bool:
        """이 갈래로 들어가면 함수를 떠나는가. 자바스크립트 · PHP 등은 break 가 없으면 다음 갈래로 이어진다"""
        for x in arms[i].named_children:
            if x.type == "break_statement":
                return False
            if k := self.leaves(x):
                return k != "skip" or "continue" in self.t(x) or self.fam == "ruby"
        return self.fam in ("js", "php", "java") and arms[i].type not in ("switch_rule", "switch_expression_arm") and i + 1 < len(arms) and self._ends(arms, i + 1)


def _in(n, box) -> bool:
    return box is not None and box.start_byte <= n.start_byte and n.end_byte <= box.end_byte


class Reader:
    """함수 → Body. 파일의 나무는 최근 것만 들고 있는다"""

    def __init__(self, g, keep: int = 40):
        self.g, self.keep, self.trees, self.bodies = g, keep, OrderedDict(), OrderedDict()

    def _tree(self, fn: dict):
        k = (fn["repo"], fn["file"])
        if k in self.trees:
            self.trees.move_to_end(k)
            return self.trees[k]
        from .extract import JSP_EXT, _parser, jsp_to_java
        got = None
        try:
            src = to_utf8(read_raw(self.g.root / fn["repo"] / fn["file"]))
            ext = "." + fn["file"].rsplit(".", 1)[-1].lower()
            if ext in JSP_EXT:
                src = jsp_to_java(src)
            if ext not in (".vue", ".svelte") and len(src) < 3_000_000:
                src = bangs.fixed(src, fn["lang"])
                got = (_parser(fn["lang"]).parse(src), src, {})
        except (OSError, KeyError, ValueError):
            pass
        self.trees[k] = got
        if len(self.trees) > self.keep:
            self.trees.popitem(last=False)
        return got

    def of(self, fn: dict) -> Body | None:
        k = fn["id"]
        if k in self.bodies:
            self.bodies.move_to_end(k)
            return self.bodies[k]
        got = self._tree(fn) if fn["kind"] not in ("born", "mybatis", "procedure") else None
        node = self._find(fn, *got) if got else None
        self.bodies[k] = Body(fn, node, got[1]) if node is not None else None
        if len(self.bodies) > 300:
            self.bodies.popitem(last=False)
        return self.bodies[k]

    @staticmethod
    def _kids(n, wide: dict, a: int, z: int) -> list:
        """a ~ z 줄을 모두 품는 자식들. 자식이 많은 마디(파일 맨 바깥)는 줄 번호를 적어 두고 골라낸다"""
        if n.named_child_count < 30:
            return n.named_children
        if n.id not in wide:
            ks = n.named_children
            wide[n.id] = ks, [k.start_point[0] for k in ks], [k.end_point[0] for k in ks]
        ks, starts, ends = wide[n.id]
        return ks[bisect_left(ends, z):bisect_right(starts, a)]

    @staticmethod
    def _find(fn: dict, tree, src: bytes, wide: dict):
        if fn["kind"] == "file":
            return tree.root_node
        a, z, best, stack, looked = fn["line"] - 1, fn["end_line"] - 1, None, [tree.root_node], 0
        if 0 in wide:                                        # 줄로 가려낼 수 없는 파일: 함수 마디를 모두 적어 두었다
            stack = [n for n in reversed(wide[0].get((a, z), []))]
        while stack:
            n = stack.pop()
            looked += 1
            if looked == 3000 and 0 not in wide:
                wide[0] = at = {}
                todo = [tree.root_node]
                while todo:
                    x = todo.pop()
                    if x.type in _FUNCS:
                        at.setdefault((x.start_point[0], x.end_point[0]), []).append(x)
                    todo.extend(reversed(x.named_children))
                return Reader._find(fn, tree, src, wide)
            if n.start_point[0] > a or n.end_point[0] < z:
                continue
            if n.type in _FUNCS and n.start_point[0] == a and n.end_point[0] == z:
                if fn["name"].startswith("<"):
                    return n
                own = [n.child_by_field_name("name")] + [n.parent.child_by_field_name(w) for w in ("name", "key", "left") if n.parent is not None]
                if fn["name"] in [text(x, src).lstrip("$") for x in own if x is not None]:
                    return n
                best = best or n
            if 0 not in wide:
                stack.extend(reversed(Reader._kids(n, wide, a, z)))
        return best


class Chosen(NamedTuple):
    """보내는 쪽이 고른 값: 이름 → 요청에서의 이름 · 요청 묶음을 통째로 담은 이름 → 어디에서"""
    vals: dict
    objs: dict


_NOTHING = Chosen({}, {})
# 하나씩 꺼내기 전에 거르거나 늘어놓기만 하는 것. 받는 쪽이 묶음인 것과 첫 인자가 묶음인 것 (map 은 다른 값으로 바꾸므로 뺀다)
_SAME_BOX = frozenset(("stream", "parallelstream", "filter", "where", "values", "entries", "items", "keys", "entryset", "keyset", "iterator", "tolist", "toarray", "sorted", "distinct", "limit", "skip", "take", "slice", "chunk", "reverse", "reversed",
                       "each_with_index", "with_index", "assequence", "withindex", "asenumerable", "each", "lazy", "sort", "orderby", "unique", "uniq", "compact", "to_a", "flat", "flatten", "all", "collect", "getitems", "orelse"))
_BOX_OF = frozenset(("enumerate", "sorted", "reversed", "list", "iter", "tuple", "set", "zip", "collect", "entries", "values", "keys", "from", "array_values", "array_filter", "array_unique", "array_keys", "array_reverse", "array_slice", "iterator_to_array", "cycle", "tqdm"))
# 받은 묶음을 풀거나 검사해서 돌려주는 부르기: schema.parse(await req.json()) · mapper.readValue(request.getInputStream(), Order.class) · OrderSchema().load(request.json)
_POUR = frozenset(("parse", "parseasync", "safeparse", "safeparseasync", "validate", "validateasync", "validatesync", "validated", "validateorfail", "cast", "load", "loads", "model_validate", "model_validate_json", "parse_obj", "parse_raw", "from_dict", "fromdict", "from_json",
                   "fromjson", "readvalue", "readtree", "treetovalue", "convertvalue", "parseobject", "deserialize", "deserializeasync", "deserializeobject", "decodefromstring", "decodefromjsonelement", "json_decode", "plaintoclass", "plaintoinstance", "assign", "structure", "dict",
                   "tojsonobject", "fromentries", "asform", "form2dict", "parse_qs", "parse_qsl", "bytes", "bufferfrom", "from", "concat", "json2map", "toentity", "tobean", "populate", "clone", "deepclone", "structuredclone", "camelizekeys", "camelcasekeys", "deep_symbolize_keys", "symbolize_keys"))
# 묶음에서 이어 부르면 여전히 묶음인 것: reader.ReadToEndAsync() · request.getReader().lines().collect(…) · order.model_dump()
_STILL = frozenset(("readtoend", "readtoendasync", "lines", "collect", "text", "tostring", "string", "json", "body", "getbody", "asjsonobject", "astext", "read", "readalltext", "decode", "trim", "strip", "dict", "model_dump", "toobject", "tojson", "to_h", "to_unsafe_h", "as_json",
                    "getdata", "data", "all", "unwrap", "getorthrow", "orelsethrow", "value", "copy", "slice", "readallbytes", "readutf8line", "readtext", "symbolize_keys", "deep_symbolize_keys", "with_indifferent_access", "validated_data", "cleaned_data", "validated"))
_RAW = frozenset(("readtoend", "readtoendasync", "lines", "collect", "read", "readalltext", "decode", "readallbytes", "to_h", "to_unsafe_h", "as_json", "toobject", "model_dump", "dict", "string", "with_indifferent_access"))          # 필드 이름이 아니다
_KEPT = frozenset(("data", "value", "output", "validated_data", "cleaned_data", "body", "dto", "payload", "result", "parsed"))          # 검사 결과에서 묶음이 든 칸: parsed.data
_HANDS = frozenset(("flatMap", "map", "then", "subscribe", "doOnNext", "flatMapMany", "concatMap", "thenCompose", "thenApply", "thenAccept", "onSuccess", "compose"))              # 받은 것을 다음 함수의 첫 인자로 넘기는 것
_BEEGO = frozenset(("GetString", "GetStrings", "GetInt", "GetInt8", "GetInt16", "GetInt32", "GetInt64", "GetUint8", "GetUint16", "GetUint32", "GetUint64", "GetFloat", "GetBool", "GetFile"))
_FLAWS = frozenset(("error", "errors", "success", "issues", "warning", "warnings", "ok", "valid", "isvalid"))
_HOLDS_NUMBER = frozenset(("big", "decimal", "integer", "int", "long", "double", "float", "number", "money", "string", "bn", "amount", "optional", "short", "byte", "monetary", "currency", "wei", "ether", "units", "array", "list", "arrays", "str", "convert", "math", "numbers"))
_BY_KEY = frozenset(("get", "getordefault", "getvalueordefault", "getorelse", "trygetvalue", "at", "getitem", "getornull", "getvalue"))          # 표에서 열쇠로 꺼내는 부르기
_TURNS = frozenset(("to", "as", "parse", "convert", "normalize", "normalise", "clean", "sanitize", "sanitise", "format", "validate", "validated", "ensure", "coerce", "cast", "safe", "num", "number", "dec", "decimal", "int", "float", "round", "strip", "trim", "escape"))          # 값을 고쳐 돌려주는 함수 이름의 머리
_EITHER = frozenset(("ternary_expression", "conditional_expression", "conditional"))
_DRAWS = frozenset(("get", "getstring", "getint", "getlong", "getdouble", "getbigdecimal", "getordefault", "fetch", "pop", "dig", "value"))          # 묶음에서 이름으로 꺼내는 부르기
_TAKES = frozenset(("get", "param", "params", "parameter", "read", "value", "form", "query", "field", "input", "arg", "argument", "find", "parse", "string", "int", "integer", "long", "decimal", "double"))
_NOT_SENT = frozenset(("session", "attribute", "attributes", "cookie", "cookies", "header", "headers", "user", "auth", "message", "locale", "bean", "context", "error", "token", "config", "setting", "url", "path", "file"))
_REQS = frozenset(("request", "req", "httprequest", "httpservletrequest", "servletrequest", "httpreq", "r"))
# 무엇을 찾을지 알려 주는 부르기: 여기에 넘긴 값으로 찾아 온 것은 서버가 적어 둔 기록이지 보낸 값이 아니다
_LOOKS = ("where", "andwhere", "orwhere", "find", "filter", "select", "query", "execute", "fetch", "load", "lookup", "search", "match", "having", "firstwhere", "get_object_or_404", "get_or_404", "first", "single", "any")
_BODY_CALL = ("json_decode(", "json.loads(", "json.parse(", "getparsedbody", "file_get_contents('php://input", 'file_get_contents("php://input')


def _seeks(name: str) -> bool:
    """무엇을 찾을지 알려 주는 부르기인가. filter_input(INPUT_POST, "id") 와 findParameterValue(request, "id") 는 읽는 것이다"""
    low = name.rpartition(".")[2].lower()
    return low.startswith(_LOOKS) and not low.startswith(("filter_input", "filter_var")) and "param" not in low


def _numeric(recv: str) -> bool:
    """BigDecimal.valueOf(x) · Money.of(x) 처럼 받은 수를 감싸기만 하는 클래스인가. Plan.valueOf(x) · Price.of(id) 는 골라 온 것이다"""
    last = recv.strip().rstrip("()").rpartition(".")[2].rpartition("::")[2]
    return not last[:1].isupper() or bool(words_of(last) & _HOLDS_NUMBER) or last.isupper()


def picks_of(L) -> "Picks":
    """분석 하나에 하나만 둔다 (나무를 다시 읽지 않게)"""
    if "_picks" not in L.__dict__:
        L._reader = Reader(L.g)
        L._picks = Picks(L, L._reader)
    return L._picks


class Picks:
    """어느 이름에 보내는 쪽이 고른 값이 들어 있는가. 부르는 쪽에서 인자로 넘어온 것도 따라간다"""

    def __init__(self, L, reader: Reader):
        self.L, self.g, self.reader, self.got = L, L.g, reader, {}

    def of(self, fid: str, depth: int = 0) -> Chosen:
        k = (fid, depth)
        if k not in self.got:
            self.got[k] = _NOTHING                           # 서로 부르는 함수
            self.got[k] = self._of(fid, depth)
        return self.got[k]

    def _of(self, fid: str, depth: int) -> Chosen:
        g, fn = self.g, self.g.funcs[fid]
        vals, objs = {}, {}
        if fid in g.entries and g.entries[fid]["method"] in ("MCP", "TOOL"):          # AI 가 부르는 도구: 인자가 모두 모델이 채운 값이다
            for p in fn.get("params") or []:
                p = str(p).strip()
                if p.startswith("{"):
                    for x in p.strip("{} ").split(","):
                        key, _, name = x.partition(":")
                        name = (name or key).split("=")[0].strip()
                        if name.isidentifier():
                            vals.setdefault(name, key.split("=")[0].strip())
                    continue
                name = p.lstrip("$*&").split("=")[0].split(":")[0].strip()
                kind = str((fn.get("param_types") or {}).get(name) or "")
                if not name.isidentifier() or name in ("self", "cls", "ctx", "context", "extra") or kind.rsplit(".", 1)[-1] in ("Context", "RunContext", "RunContextWrapper", "McpServer", "CancellationToken"):
                    continue
                if fn["lang"] in ("javascript", "typescript", "js", "go") and kind not in ("string", "number", "int", "boolean", "bool"):
                    objs.setdefault(name, "tool")
                else:
                    vals.setdefault(name, name)
                    if kind[:1].isupper() and kind not in ("String", "Integer", "Long", "Double", "Boolean", "Optional", "List", "Annotated", "Literal"):
                        objs.setdefault(name, "tool")
        elif fid in g.entries or fid in g.before:
            for i in self.L.inputs(fid):
                if i.get("where") in ("header", "headers") or not str(i["name"]).replace(".", "_").isidentifier():
                    continue
                (objs if i.get("whole") else vals)[i["name"]] = i.get("where") or "" if i.get("whole") else i["name"].rpartition(".")[2]
            ps = [str(p).split(":")[0].strip() for p in fn.get("params") or []]
            if (g.entries.get(fid) or {}).get("framework") == "graphql" and fn["lang"] in ("javascript", "typescript", "tsx") and len(ps) > 1 and ps[1].isidentifier() and ps[1] not in ("ctx", "context", "info", "_"):
                objs.setdefault(ps[1], "graphql")            # (parent, args, ctx) => … args.input.amount
        elif depth < 3:
            for c, dst_args in self._callers(fid):
                up = self.of(c["caller"], depth + 1)
                body = self.reader.of(g.funcs[c["caller"]]) if up.vals or up.objs else None
                if body is not None:
                    self._handed(fn, body, up, c, vals, objs)
        body = self.reader.of(fn)
        if body is None:
            return Chosen(vals, objs)
        got = Chosen(vals, objs)
        fresh = set()
        if body.fam == "js":
            fresh = {nm for nm, _where, _at in pulled(body.t(body.node))}
            for nm, _where, _at in pulled(body.t(body.node)):
                vals.setdefault(nm, nm)
            for nm in self._streamed(body):
                objs.setdefault(nm, "body")
        named_same, puts = {}, {}                            # 요청의 이름과 같은 이름의 변수: const pack = catalog.find(x => x.id === req.body.pack) 의 pack 은 보낸 값이 아니다
        if fid in g.entries or fid in g.before:
            own = {t.lstrip("$") for p in fn.get("params") or [] for t in _split(str(p))}
            for p in body.puts:
                if not p.pair and (nm := p.to.strip().lstrip("$")) in vals and nm.isidentifier():
                    puts.setdefault(nm, []).append(p)
            named_same = {nm: vals.pop(nm) for nm, ps in puts.items() if nm not in fresh and nm not in own and not any(self._again(body, p.val, nm) for p in ps)}
        self._spread(body, got)
        back = {nm: k for nm, k in named_same.items() if nm not in vals and any(self._touches(body, p.val, got, k) for p in puts[nm])}
        if back:                                             # const amount = toMinor(req.body.amount): 아는 부르기가 아니어도 보낸 값이 들어갔다
            vals.update(back)
            self._spread(body, got)
        return got

    @staticmethod
    def _again(body: Body, n, nm: str) -> bool:
        """그 이름의 변수를 다시 쓰는 식인가: amount = Number(amount). req.body.amount 의 amount 는 칸 이름이다"""
        stack = [n]
        while stack:
            x = stack.pop()
            if x is None:
                continue
            if x.type in _NAME and body.t(x).lstrip("$") == nm:
                up = x.parent
                if up is None or not (up.type in _MEMBER and up.named_children[0].id != x.id or up.type in _CALL and (y := up.child_by_field_name("name") or up.child_by_field_name("method")) is not None and y.id == x.id):
                    return True
            stack.extend(x.named_children)
        return False

    def _touches(self, body: Body, n, got: Chosen, name: str) -> bool:
        """이 식에 보낸 그 값이 들어 있는가. priceOf(req.body.id) 의 id 처럼 이름이 다른 것은 무엇을 찾을지 알려 준 것이다"""
        stack = [n]
        while stack:
            x = stack.pop()
            if x is None or x.type in _FUNCS or x.type in _STRING:
                continue
            c = body.by.get(x.id)
            if c is not None and c.recv != "new" and _seeks(c.name):
                stack.append(body.run._parts(x)[1])
                continue
            if x.is_named and (x.type in _NAME or x.type in _MEMBER or x.type in _INDEX or x.type in _CALL):
                if (k := self.picks(body, x, got)):
                    if k.lower() == name.lower():
                        return True
                    continue
                if self.whole(body, x, got):
                    return True
            stack.extend(x.named_children)
        return False

    def _spread(self, body: Body, got: Chosen) -> None:
        """고른 값이 담기는 이름들을 찾는다"""
        vals, objs = got
        for _ in range(2):                                   # 뒤에 적은 것에서 앞의 이름이 나오기도 한다
            for p in body.puts:
                if p.pair:
                    continue
                to = p.to.strip().lstrip("$@").removeprefix("self.").removeprefix("this.")
                if to.startswith("{") and self.whole(body, p.val, got):                      # const { amount, to: dest } = dto
                    checked = self._poured(body, p.val)
                    for x in to.strip("{} ").split(","):
                        key, _, name = x.partition(":")
                        name = (name or key).split("=")[0].strip()
                        if name.isidentifier() and checked and key.strip() in _KEPT:          # const { value, error } = schema.validate(req.body)
                            objs.setdefault(name, "body")
                        elif name.isidentifier() and not (checked and key.strip() in _FLAWS):
                            vals.setdefault(name, key.strip())
                    continue
                if body.fam == "go" and "," in to:           # amt, err := strconv.ParseFloat(r.FormValue("amount"), 64)
                    to = to.partition(",")[0].strip()
                if not to.replace(".", "").replace("_", "a").isalnum() or to == "_":
                    continue
                if (key := self.picks(body, p.val, got)):
                    vals.setdefault(to, key)
                if (not key or key in _KEPT) and self.whole(body, p.val, got):
                    objs.setdefault(to, "body")
            for names, seq in [*body.turns, *self._lent(body)]:                                      # for (const item of req.body.items) · dto.getItems().forEach(item -> …)
                if (key := self._box(body, seq, got)):
                    for nm in names:
                        vals.setdefault(nm, key)
                        objs.setdefault(nm, "item")
            for c in body.calls:                             # request.bodyToMono(Order.class).flatMap(order -> …) · req.json().then((body) => …)
                if c.name in _HANDS and c.nodes and body.fam in ("java", "kotlin", "js"):
                    head = body.t(c.nodes[0])[:80]
                    nm = head.partition("->" if body.fam in ("java", "kotlin") else "=>")
                    nm = nm[0].removeprefix("async").strip("({ )").split(",")[0].split(":")[0].split()[-1:] if nm[1] else []
                    if nm and nm[0].isidentifier() and nm[0] not in vals and self.whole(body, body.run._parts(c.node)[1], got):
                        objs.setdefault(nm[0], "body")
            for c in body.calls:                             # sb.append(line) · TryUpdateModelAsync(order) · BeanUtils.populate(order, request.getParameterMap())
                nm = c.name.rpartition(".")[2].lower()
                if (nm in ("append", "tryupdatemodelasync", "tryupdatemodel", "updatemodel", "populate", "populateobject") or nm == "push" and body.fam == "js" or nm in ("load", "setattributes") and body.fam == "php") and c.nodes:
                    to = c.recv if nm in ("append", "push", "load", "setattributes") else c.args[1] if nm == "populateobject" and len(c.args) > 1 else c.args[0]
                    to = str(to or "").strip().lstrip("$&").removeprefix("this.")
                    if to.isidentifier() and to not in vals and (nm in ("tryupdatemodelasync", "tryupdatemodel", "updatemodel") or nm == "append" and vals.get(str(c.args[0]).strip()) in ("readLine", "readline") or
                                                                 any(self.whole(body, x, got) for x in c.nodes)):
                        objs.setdefault(to, "body")

    @staticmethod
    def _lent(body: Body) -> list:
        """콜백이 하나씩 받는 이름들과 그 묶음 [(이름들, 묶음 마디)]"""
        if (out := getattr(body, "lent", None)) is None:
            out = body.lent = []
            for c in body.calls:
                got = each.handed(body.fam, c.name.rpartition(".")[2], c.recv, len(c.nodes)) if c.nodes and c.recv != "new" else None
                if got is None or got[1] >= len(c.nodes):
                    continue
                cb = Picks._bare(c.nodes[got[1]])
                if cb is None or cb.type not in each.CALLBACK:
                    continue
                seq = body.run._parts(c.node)[1] if got[0] == "recv" else c.nodes[got[0]]
                names = each.taken(cb, body.src, body.fam)
                out.append(([nm for i in got[2] if i < len(names) for nm in names[i]], seq))
        return out

    def _box(self, body: Body, n, got: Chosen) -> str:
        """하나씩 꺼내 보는 묶음을 보내는 쪽이 골랐는가 → 요청에서의 이름. 통째로 받은 목록이면 "body" """
        for _ in range(8):
            n = self._bare(n)
            if n is None:
                return ""
            if (key := self.picks(body, n, got)):
                return key
            if self.whole(body, n, got):
                return "body"
            c = body.by.get(n.id)
            if c is None:
                return ""
            name, recv = c.name.rpartition(".")[2].lower(), body.run._parts(n)[1]
            if name in _BOX_OF and c.nodes and (recv is None or body.t(recv).strip() in ("Object", "Array", "itertools", "Arrays", "List", "Set")):
                n = c.nodes[0]
            elif name in _SAME_BOX and recv is not None:
                n = recv
            else:
                return ""
        return ""

    _ASKED = ("req", "request", "ctx.req", "context.req", "this.req")

    def _streamed(self, body: Body) -> list:
        """요청 본문을 조각으로 받는 이름: req.on("data", (chunk) => …) · for await (const chunk of req)"""
        out = []
        for c in body.calls:
            if c.name.rpartition(".")[2] in ("on", "once", "addListener") and len(c.nodes) > 1 and str(c.recv or "").strip() in self._ASKED and body.t(c.nodes[0]).strip("\"'`") == "data":
                head = body.t(c.nodes[1])[:80].partition("=>")[0].removeprefix("async").removeprefix("function").strip("( )")
                nm = head.split(")")[0].split(",")[0].split(":")[0].strip("( ")
                out += [nm] if nm.isidentifier() else []
        t = body.t(body.node)
        i = t.find("for await (")
        while i >= 0:
            head, of, src = t[i + 11:i + 160].partition(" of ")
            if of and src.split(")")[0].strip() in self._ASKED and head.split() and head.split()[-1].isidentifier():
                out.append(head.split()[-1])
            i = t.find("for await (", i + 11)
        return out

    def _own_reader(self, body: Body) -> str:
        """이 함수의 클래스가 요청을 자기 메서드나 칸으로 읽는 틀의 것인가: beego 컨트롤러의 c.GetString("id") · ASP.NET 웹폼의 txtAmount.Text"""
        fn = body.fn
        k = ("own", fn["repo"], fn["file"], fn.get("cls"))
        if k not in self.got:
            c = self.g._class(fn["repo"], fn["cls"]) if fn.get("cls") and body.fam in ("go", "csharp") else None
            bases = {str(b).rsplit(".", 1)[-1] for cc in self.g._chain_of(c) for b in cc["bases"]} if c else set()
            self.got[k] = "beego" if body.fam == "go" and "Controller" in bases else "webforms" if body.fam == "csharp" and bases & {"Page", "UserControl", "MasterPage"} else ""
        return self.got[k]

    def _callers(self, fid: str) -> list:
        g, out = self.g, []
        for e in g.rev.get(fid, [])[:12]:
            if e["type"] != "call" or e["src"] not in g.funcs:
                continue
            for idx, es in g.fwd_by_call(e["src"]).items():
                if idx is not None and any(x["dst"] == fid for x in es) and 0 <= idx < len(g.calls):
                    out.append((g.calls[idx], None))
        return out[:12]

    def _handed(self, fn: dict, body: Body, up: Chosen, c: dict, vals: dict, objs: dict) -> None:
        """부르는 쪽의 인자가 고른 값이면 받는 이름도 고른 값이다"""
        got = next((x for x in body.calls if x.line == c["line"] and x.name.split(".")[-1] == c["name"].split(".")[-1]), None)
        if got is None:
            return
        ps = [str(p) for p in fn.get("params") or []]
        if ps and ps[0] in ("self", "cls"):
            ps = ps[1:]
        for i, a in enumerate(got.nodes):
            name = ps[i].lstrip("$*&").split("=")[0].split(":")[0].strip() if i < len(ps) else ""
            if a.type in ("keyword_argument", "named_argument") and a.child_by_field_name("value") is not None:
                name, a = body.t(a.child_by_field_name("name")), a.child_by_field_name("value")
            elif body.fam == "php" and a.type == "argument" and a.child_by_field_name("name") is not None:
                name, a = body.t(a.child_by_field_name("name")), a.named_children[-1]
            if a.type in ("object", "dictionary", "hash", "array_creation_expression", "initializer_expression"):           # pay({ orderId, amount }) → 받는 쪽의 이름이나 dto.amount
                for x in a.named_children:
                    k = x.child_by_field_name("key") or (x.named_children[0] if len(x.named_children) == 2 else x)
                    v = x.child_by_field_name("value") or (x.named_children[-1] if x.named_children else x)
                    key = body.t(k).strip("\"'`: ")
                    if key.isidentifier() and self.picks(body, v, up):
                        vals.setdefault(key if i < len(ps) and ps[i].lstrip().startswith("{") else f"{name}.{key}" if name.isidentifier() else key, key)
                continue
            if not name.isidentifier():
                continue
            if (key := self.picks(body, a, up)):
                vals.setdefault(name, key)
            elif self.whole(body, a, up):
                objs.setdefault(name, "body")

    # ------------------------------------------------------------------ 식 하나
    @staticmethod
    def _head(s: str) -> tuple | None:
        """맨 바깥의 식: chains 는 인자 안의 식을 먼저 내놓는다"""
        s = s.replace("(await ", "(").removeprefix("await ")
        if "::$" in s[:60]:                                  # Yii::$app->request->post()
            s = s.partition("::")[2]
        at = len(s) - len(s.lstrip("$@"))
        return next((x for x in chains(s) if x[2] == at), None)

    def _chain(self, s: str) -> str:
        """dto.getAmount() · $data['amount'] · data["amount"] · params[:amount] → dto.amount"""
        got = self._head(s)
        return ".".join([got[0].rstrip("()"), *(m for m, via in got[1])]) if got else ""

    @staticmethod
    def _bare(n):
        """괄호 · await · 형 변환을 벗긴 식"""
        while n is not None and n.type in _LIFT and n.named_child_count:
            n = n.named_children[-1 if n.type in ("cast_expression", "type_conversion_expression") else 0]
        return n

    def _poured(self, body: Body, n) -> bool:
        """받은 묶음을 검사해서 결과로 감싸 돌려주는 부르기인가: safeParse(…) · schema.validate(…)"""
        n = self._bare(n)
        c = body.by.get(n.id) if n is not None else None
        return c is not None and c.name.rpartition(".")[2].lower().startswith(("safeparse", "validate"))

    def whole(self, body: Body, n, got: Chosen, depth: int = 0) -> bool:
        """요청 묶음 전체인가: req.body · request.get_json() · $request->all() · json_decode(…php://input…) · order_params.
        풀거나 검사한 것(schema.parse(await req.json()) · new Gson().fromJson(request.getReader(), Order.class))과 옮겨 담은 것({...req.body} · Order(**data))도 묶음이다"""
        n = self._bare(n)
        if n is None or depth > 6:
            return False
        s = body.t(n)[:600]
        nm = s.strip().lstrip("$@&*")
        if nm in got.objs:
            return True
        if body.fam == "ruby" and (nm == "params" or nm.endswith("_params") and nm.isidentifier() or nm.startswith("params.require(") or nm.startswith("params.permit(")):
            return True
        if n.type in _CALL | _MEMBER | _INDEX | _NAME:
            if (ch := self._head(s)):
                root, mem, _ = ch
                if len(mem) <= 3 and all(v in (".", "()") for _m, v in mem):
                    path, where = asked(root, mem, body.fam)
                    if (where in ("body", "form", "get", "post", "request", "query", "query/form") or where == "path" and body.fam == "go") and not path:          # vars := mux.Vars(r)
                        return True
            low = "".join(s.lower().split())
            if any(w in low for w in _BODY_CALL) and any(w in low for w in ("php://input", "request.body", "req.body", "getcontent()", "request.data", "event.body", "event['body']", 'event["body"]', "getparsedbody")):
                return True
        if body.fam == "kotlin" and n.type in _BINARY and n.named_child_count == 2 and n.named_children[1].type == "parenthesized_expression" and "<" in body.t(n.named_children[0]):
            head = body.t(n.named_children[0]).split("<")[0].strip().rpartition(".")[2].lower()          # Json.decodeFromString<Order>(text) 은 문법 나무에서 크기 비교로 읽힌다
            return head in _POUR and self.whole(body, n.named_children[1], got, depth + 1)
        if n.type in _BINARY and n.named_child_count >= 2:   # req.body || {}
            return self.whole(body, n.named_children[0], got, depth + 1)
        if n.type in _EITHER:                                # request.json if request.is_json else request.form
            cond, yes, no = body.split(n)
            return any(self.whole(body, x, got, depth + 1) for x in (yes if yes is not None else cond, *no))          # PHP 의 $_POST ?: []
        if n.type in ("object", "dictionary", "hash", "array_creation_expression"):
            return any(x.type in ("spread_element", "dictionary_splat", "hash_splat_argument", "variadic_unpacking") and x.named_child_count and self.whole(body, x.named_children[0], got, depth + 1) for x in n.named_children)
        if n.type in _MEMBER:                                # parsed.data · form.cleaned_data
            path = self._chain(s)
            root, _, last = path.partition(".")
            return last in _KEPT and root in got.objs or path.endswith((".validated_data", ".cleaned_data"))
        c = body.by.get(n.id) if n.type in _CALL or n.type in _NEW else None
        if c is None:
            return False
        name = c.name.rpartition(".")[2].rpartition("::")[2].split("<")[0]
        if name == "parse_args" and body.fam == "python" and not c.nodes and b"reqparse" in body.src:             # Flask-RESTful. argparse 의 것은 명령줄이다
            return True
        args = [x.named_children[0] if x.type in ("dictionary_splat", "keyword_argument", "spread_element", "hash_splat_argument") and x.named_child_count == 1 else x for x in c.nodes[:2]]
        args = [x.child_by_field_name("value") if x.type in ("keyword_argument", "named_argument") and x.child_by_field_name("value") is not None else x for x in args]
        if (name.lower() in _POUR or name[:1].isupper() and len(c.nodes) == 1 and (n.type in _NEW or body.fam in ("python", "kotlin"))) and any(self.whole(body, x, got, depth + 1) for x in args):
            return True
        recv = n.child_by_field_name("object") or n.child_by_field_name("receiver") or (body.run._parts(n)[1] if n.type in _CALL else None)
        return recv is not None and name.lower() in _STILL and self.whole(body, recv, got, depth + 1)

    def _said(self, body: Body, n) -> str:
        """이 식의 글에서 찾는 부르기에 넘긴 인자를 지운 것: Coupon::where('code', $request->code)->first()->points 에서 보낸 것은 번호뿐이다"""
        a, cuts, x = n.start_byte, [], n
        for _ in range(16):
            x = self._bare(x)
            c = body.by.get(x.id) if x is not None else None
            if c is not None:
                if c.recv != "new" and (_seeks(c.name) or c.name.rpartition(".")[2].lower() in _BY_KEY):
                    cuts += [(k.start_byte - a, k.end_byte - a) for k in c.nodes if k.type not in _STRING and k.type not in ("simple_symbol", "hash_key_symbol")]
                x = body.run._parts(x)[1]
            elif x is not None and (x.type in _MEMBER or x.type in _INDEX) and x.named_children:
                x = x.named_children[0]
            else:
                break
        raw = bytearray(body.src[a:n.end_byte])
        for i, j in cuts:
            raw[i:j] = b" " * (j - i)
        return raw.decode("utf-8", "replace").strip()

    def _own_text(self, body: Body, n, c, a0, name: str) -> str:
        """이름을 적어 꺼내는 부르기의 글. 뒤의 인자에 적은 것은 그 부르기가 돌려주는 값이 아니다: axios.post('https://…', { code: req.query.code }) 의 답은 상대가 준 것이다"""
        said = self._said(body, n)
        if c is None or len(c.nodes) < 2 or a0 is None or a0.type not in _STRING or name in _SAME:
            return said
        raw, a = bytearray(said.encode("utf-8", "replace")), n.start_byte + len(body.src[n.start_byte:n.end_byte]) - len(body.src[n.start_byte:n.end_byte].lstrip())
        for x in c.nodes[1:]:
            i, j = x.start_byte - a, x.end_byte - a
            if 0 <= i < j <= len(raw):
                raw[i:j] = b" " * (j - i)
        return raw.decode("utf-8", "replace")

    def picks(self, body: Body, n, got: Chosen, depth: int = 0) -> str:
        """이 식의 값을 보내는 쪽이 골랐으면 요청에서의 이름, 아니면 빈 글"""
        while n is not None and n.type in _LIFT and n.named_child_count:
            n = n.named_children[-1 if n.type in ("cast_expression", "type_conversion_expression") else 0]
        if n is None or depth > 8:
            return ""
        t = n.type
        if t in _STRING or n.end_byte - n.start_byte > 3000:
            return ""
        s = body.t(n).strip()
        nm = s.lstrip("$@&*")
        if t in _NAME:
            return got.vals.get(nm, "")
        if t in _MEMBER or t in _INDEX or t in _CALL:
            if (k := self._from_whole(body, n, got, depth)):
                return k
            if t in _INDEX and n.named_child_count > 1 and (by := self._bare(n.named_children[-1] if n.named_children[-1].type != "bracketed_argument_list" else next(iter(n.named_children[-1].named_children), None))) is not None and (by.type in _MEMBER or by.type in _INDEX or by.type in _CALL) and self.picks(body, by, got, depth + 1):          # PRICES[req.body.plan] 은 서버가 적어 둔 값이고 req.body[key] 는 보낸 값이다
                return body.t(by)[:60] if self.whole(body, n.named_children[0], got, depth + 1) else ""
            path = self._chain(s)
            root, _, last = path.partition(".")
            own = self._own_reader(body) if body.fam in ("go", "csharp") else ""
            if own == "beego" and t in _CALL and (c := body.by.get(n.id)) is not None and c.nodes and c.name.rpartition(".")[2] in _BEEGO:
                return body.t(c.nodes[0]).strip("\"`")
            if own == "webforms" and t in _MEMBER and last in ("Text", "SelectedValue", "Checked", "Value") and root.isidentifier() and not root.lower().startswith(("lbl", "label", "lit", "btn", "button", "lnk")):
                return root
            if path in got.vals:
                return got.vals[path]
            if t in _CALL:
                if (c := body.by.get(n.id)) is not None and c.nodes and c.name.rpartition(".")[2].lower() in _SUMS and (key := self._summed(body, n, got, depth)):
                    return key
                seg = last.split(".")
                while len(seg) > 1 and (seg[-1].lower() in _SAME or seg[-1].lower() in _SAME_BOX or seg[-1].lower() in _SUMS):          # i[:price].to_i · cart.getItems().stream()
                    seg.pop()
                last = ".".join(seg)
            if t in _CALL and root in got.objs and last.lower() in _RAW and not s.rstrip("() ").rpartition(".")[2].lower().startswith("get"):
                return ""
            if last and root in got.objs and (t not in _CALL or "(" not in s.replace("()", "") or len(chains(s)) <= 2 and s.count("(") <= 2 and "." not in last):
                return last.rpartition(".")[2]
            if path.split(".")[0] in ("self", "this") and last in got.vals:
                return got.vals[last]
            if last and (t not in _CALL or "(" not in s.replace("()", "") or s.count("(") == 1):
                end = last.rpartition(".")[2]
                if ".validated_data." in path or ".cleaned_data." in path or body.fam == "ruby" and root.endswith("_params"):           # form.cleaned_data["amount"] · order_params[:amount]
                    return end
                if t not in _CALL and root in got.vals and end not in ("length", "size", "count"):                 # const order = req.body.order; order.amount
                    return end
            if t in _CALL:
                c = body.by.get(n.id)
                name = (c.name if c else "").lower()
                a0 = c.nodes[0] if c and c.nodes else None
                while a0 is not None and a0.type in _LIFT and a0.named_child_count == 1:
                    a0 = a0.named_children[0]
                wraps = name.rpartition(".")[2] not in ("of", "from", "valueof") or _numeric(c.recv)
                direct = named(self._own_text(body, n, c, a0, name)[:300], body.fam) if a0 is None or a0.type in _STRING or a0.type in ("simple_symbol", "hash_key_symbol") or name in _SAME and wraps or name == "filter_input" or body.fam == "go" and c.recv in _PACKAGE else []
                if direct and s.count("(") <= 2:
                    return direct[0][0]
                if name.rpartition(".")[2] in _SUMS:
                    return self._summed(body, n, got, depth)
                if c is not None and (name in _SAME or name in _GROW) and wraps:
                    recv = n.child_by_field_name("object") or n.child_by_field_name("receiver") or body.run._parts(n)[1]
                    for x in [*c.nodes, recv]:
                        if x is not None and (key := self.picks(body, x, got, depth + 1)):
                            return key
                if c is not None and len(c.nodes) == 1 and not _seeks(c.name) and head_of(c.name.rpartition(".")[2]) in _TURNS:          # 이 저장소가 만든 toCents(req.body.amount) · normalizeAmount(x)
                    return self.picks(body, c.nodes[0], got, depth + 1)
                return ""
            direct = named(self._said(body, n)[:300], body.fam)
            return direct[0][0] if direct else ""
        if t in _NEW:
            c = body.by.get(n.id)
            return next((k for x in c.nodes if (k := self.picks(body, x, got, depth + 1))), "") if c and c.name.lower() in _SAME else ""
        if t in _BINARY or t == "binary_operator":           # 뒤의 것은 파이썬의 셈
            a, op, b = body.two(n)
            if op in _ARITH:
                x, y = self.picks(body, a, got, depth + 1), self.picks(body, b, got, depth + 1)
                return y if x and y and words_of(y) & _MONEY and not words_of(x) & _MONEY else x or y          # 수량 × 값이면 값을 골랐다는 것이 먼저다
            return ""
        if t in _EITHER:
            cond, yes, no = body.split(n)
            return self.picks(body, yes if yes is not None else cond, got, depth + 1) or next((k for x in no if (k := self.picks(body, x, got, depth + 1))), "")
        if t in _NOT:
            return self.picks(body, n.named_children[-1], got, depth + 1) if n.named_children else ""
        return ""

    def _from_whole(self, body: Body, n, got: Chosen, depth: int) -> str:
        """이름을 붙이지 않은 묶음에서 꺼낸 것: (req.body || {}).amount · (request.get_json() or {}).get("amount") · _.get(req.body, "amount") · ParamUtil.getString(request, "amount")"""
        c, key, box = body.by.get(n.id), "", None
        if c is None:                                        # a.b · a["b"]
            box = n.child_by_field_name("object") or n.child_by_field_name("value") or n.child_by_field_name("operand") or (n.named_children[0] if n.named_children else None)
            last = n.named_children[-1] if n.named_child_count > 1 else None
            key = body.t(last).strip("\"'`:$") if last is not None and (n.type in _MEMBER or last.type in _STRING or last.type in ("simple_symbol", "bracketed_argument_list")) else ""
        elif c.nodes and (k := self._bare(c.nodes[0])) is not None and k.type in _STRING | {"simple_symbol"} and c.name.rpartition(".")[2].lower() in _DRAWS:
            box, key = body.run._parts(n)[1], body.t(k).strip("\"'`:")
        elif len(c.nodes) > 1 and c.recv != "new" and (k := self._bare(c.nodes[1])) is not None and k.type in _STRING:
            name = c.name.rpartition(".")[2].rpartition("::")[2]
            ws, box = words_of(name), self._bare(c.nodes[0])
            if not ws & _TAKES or ws & _NOT_SENT or box is None:
                return ""
            said = body.t(box).strip().lstrip("$&*")
            key = body.t(k).strip("\"'`").rpartition(".")[2]          # _.get(req.body, "pay.amount")
            return key if key.isidentifier() and (said in _REQS or self.whole(body, box, got, depth + 1)) else ""
        if box is None or not key.isidentifier():
            return ""
        inner = self._bare(box)
        return key if inner is not None and (inner.type in _BINARY or inner.type in _EITHER or inner.type == "boolean_operator") and self.whole(body, inner, got, depth + 1) else ""

    def _summed(self, body: Body, n, got: Chosen, depth: int) -> str:
        """하나씩 더해 만든 값에 고른 금액이나 수량이 들어 있으면 그 이름. 값을 꺼내는 일은 앞의 map 에서 하기도 한다"""
        out = ""
        for _ in range(5):
            c = body.by.get(n.id) if n is not None else None
            if c is None:
                break
            stack = list(reversed(c.nodes))
            while stack:
                x = stack.pop()
                if x.is_named and (x.type in _NAME or x.type in _MEMBER or x.type in _INDEX or x.type in _CALL):
                    ws = words_of(k) if (k := self.picks(body, x, got, depth + 1)) else set()
                    if ws & _MONEY:
                        return k
                    out = out or (k if ws & _COUNTS else "")
                stack.extend(reversed(x.named_children))
            n = self._bare(body.run._parts(n)[1])
        return out

    def key(self, body: Body, n, got: Chosen) -> str:
        """식 안 어디에든 고른 값이 있으면 그 이름"""
        stack = [n]
        while stack:
            x = stack.pop()
            if x is None or x.type in _FUNCS:
                continue
            if x.is_named and (x.type in _NAME or x.type in _MEMBER or x.type in _INDEX or x.type in _CALL):
                if (k := self.picks(body, x, got)):
                    return k
            stack.extend(x.named_children)
        return ""
