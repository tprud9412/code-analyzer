"""조건식 상수 계산 (죽은 분기 제거용).

함수 안에서 리터럴로 한 번만 대입된 지역 변수(num = 106, guess = "ABC")를 넣어
if / 삼항 / switch 조건이 항상 참·거짓인지 계산한다. 하나라도 모르는 값이 있으면 None.
지원: 정수·실수·문자열·문자·불리언, + - * / % 비교 && || ! , s.charAt(i), s.length(), len(s)
"""
from __future__ import annotations

import ast
import re

_UNKNOWN = object()


def literal_value(node_type: str, text: str):
    t = text.strip()
    if not node_type and len(t) >= 2 and t[0] in "\"'" and t[-1] == t[0] and t[0] not in t[1:-1].replace("\\" + t[0], ""):
        return t[1:-1]                    # 노드 종류 없이 텍스트만 받은 경우 ('A', "x")
    if node_type in ("decimal_integer_literal", "integer", "number", "hex_integer_literal") or re.fullmatch(r"-?\d+[lL]?", t):
        try:
            return int(t.rstrip("lL"), 0)
        except ValueError:
            try:
                return float(t)
            except ValueError:
                return _UNKNOWN
    if node_type in ("decimal_floating_point_literal", "float"):
        try:
            return float(t.rstrip("fFdD"))
        except ValueError:
            return _UNKNOWN
    if node_type in ("true", "false") or t in ("true", "false", "True", "False"):
        return t.lower() == "true"
    if node_type == "character_literal" and len(t) >= 3:
        return t[1:-1]
    if node_type in ("string_literal", "string", "encapsed_string") and len(t) >= 2 and t[0] in "\"'`" and t[-1] == t[0]:
        body = t[1:-1]
        if "${" in body or (t[0] == '"' and node_type == "encapsed_string" and "$" in body):
            return _UNKNOWN
        return body
    return _UNKNOWN


_OPS = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b,
        ast.Mod: lambda a, b: a % b, ast.FloorDiv: lambda a, b: a // b,
        ast.Div: lambda a, b: (a // b if isinstance(a, int) and isinstance(b, int) else a / b)}
_CMP = {ast.Gt: lambda a, b: a > b, ast.GtE: lambda a, b: a >= b, ast.Lt: lambda a, b: a < b, ast.LtE: lambda a, b: a <= b,
        ast.Eq: lambda a, b: a == b, ast.NotEq: lambda a, b: a != b,
        ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}


def _ev(n):
    if isinstance(n, ast.Constant):
        return n.value
    if isinstance(n, ast.Subscript):
        v = _ev(n.value)
        sl = n.slice
        if v is _UNKNOWN or not isinstance(v, (str, list, tuple)):
            return _UNKNOWN
        try:
            if isinstance(sl, ast.Slice):
                lo = _ev(sl.lower) if sl.lower is not None else None
                hi = _ev(sl.upper) if sl.upper is not None else None
                if lo is _UNKNOWN or hi is _UNKNOWN:
                    return _UNKNOWN
                return v[lo:hi]
            i = _ev(sl)
            return v[i] if isinstance(i, int) else _UNKNOWN
        except Exception:  # noqa: BLE001
            return _UNKNOWN
    if isinstance(n, (ast.List, ast.Tuple, ast.Set)):
        vals = [_ev(x) for x in n.elts]
        if any(x is _UNKNOWN for x in vals):
            return _UNKNOWN
        if isinstance(n, ast.Set):
            try:
                return set(vals)
            except TypeError:                        # 해시할 수 없는 원소 ({[1], 2}) — 평가 불가로 본다
                return _UNKNOWN
        return vals
    if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
        a, b = _ev(n.left), _ev(n.right)
        if a is _UNKNOWN or b is _UNKNOWN:
            return _UNKNOWN
        try:
            return _OPS[type(n.op)](a, b)
        except Exception:  # noqa: BLE001
            return _UNKNOWN
    if isinstance(n, ast.UnaryOp):
        v = _ev(n.operand)
        if v is _UNKNOWN:
            return _UNKNOWN
        if isinstance(n.op, ast.Not):
            return not v
        if isinstance(n.op, ast.USub):
            return -v
        if isinstance(n.op, ast.UAdd):
            return v
        return _UNKNOWN
    if isinstance(n, ast.BoolOp):
        vals = [_ev(x) for x in n.values]
        if any(v is _UNKNOWN for v in vals):
            # 단락 평가로 결정되는 경우
            if isinstance(n.op, ast.And) and any(v is False for v in vals):
                return False
            if isinstance(n.op, ast.Or) and any(v is True for v in vals):
                return True
            return _UNKNOWN
        return all(vals) if isinstance(n.op, ast.And) else any(vals)
    if isinstance(n, ast.Compare) and len(n.ops) == 1 and type(n.ops[0]) in _CMP:
        a, b = _ev(n.left), _ev(n.comparators[0])
        if a is _UNKNOWN or b is _UNKNOWN:
            return _UNKNOWN
        try:
            return _CMP[type(n.ops[0])](a, b)
        except Exception:  # noqa: BLE001
            return _UNKNOWN
    return _UNKNOWN


_IDENT = re.compile(r"(?<![\w.'\"$])(\$?[A-Za-z_]\w*)(?![\w(])")


def evaluate(expr: str, consts: dict):
    """상수 계산 결과 (모르면 _UNKNOWN)."""
    if not expr or len(expr) > 300:
        return _UNKNOWN
    e = expr.strip()
    while e.startswith("(") and e.endswith(")") and e.count("(") == e.count(")"):
        inner = e[1:-1]
        depth, ok = 0, True
        for ch in inner:
            depth += ch == "("
            depth -= ch == ")"
            if depth < 0:
                ok = False
                break
        if not ok:
            break
        e = inner.strip()

    def sval(name):
        v = consts.get(name.lstrip("$"), _UNKNOWN)
        return v

    def charat(m):
        v = sval(m.group(1)) if m.group(1)[0] not in "\"'" else m.group(1)[1:-1]
        i = int(m.group(2))
        if isinstance(v, str) and 0 <= i < len(v):
            return repr(v[i])
        return "__UNK__"

    def length(m):
        v = sval(m.group(1) or m.group(2))
        return str(len(v)) if isinstance(v, str) else "__UNK__"

    e = re.sub(r"(\"[^\"]*\"|'[^']*'|\$?[A-Za-z_]\w*)\.charAt\(\s*(\d+)\s*\)", charat, e)
    e = re.sub(r"(?:\b(\$?[A-Za-z_]\w*)\.length\(\)|\b(?:len|strlen)\(\s*(\$?[A-Za-z_]\w*)\s*\))", length, e)
    if re.search(r"\b(?!in\b|not\b|and\b|or\b)[A-Za-z_]\w*\s*\(", e):
        return _UNKNOWN          # 다른 함수 호출이 남아 있으면 모름
    if re.search(r"(?<!\bin)(?<!\bnot)(?<!\band)(?<!\bor)\b\w+\(", e):
        return _UNKNOWN
    e = e.replace("===", "==").replace("!==", "!=").replace("&&", " and ").replace("||", " or ")
    e = re.sub(r"!(?!=)", " not ", e)
    e = re.sub(r"\btrue\b", "True", e)
    e = re.sub(r"\bfalse\b", "False", e)

    unknown = []

    def ident(m):
        nm = m.group(1)
        if nm in ("and", "or", "not", "True", "False", "__UNK__"):
            return nm
        v = sval(nm)
        if v is _UNKNOWN:
            unknown.append(nm)
            return "__UNK__"
        return repr(v)

    e = _IDENT.sub(ident, e)
    if unknown or "__UNK__" in e:
        return _UNKNOWN
    try:
        tree = ast.parse(e, mode="eval")
    except SyntaxError:
        return _UNKNOWN
    return _ev(tree.body)


def decide(expr: str, consts: dict):
    """True / False / None(모름)"""
    v = evaluate(expr, consts)
    if v is _UNKNOWN:
        return None
    return bool(v)


UNKNOWN = _UNKNOWN
