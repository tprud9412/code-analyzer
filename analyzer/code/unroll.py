"""주소를 글자로 적지 않은 등록을 풀어 쓴다: 표를 도는 반복문, 대신 등록해 주는 함수, 배열째 넘기는 등록, 이름 붙인 주소.

  for path, methods, fn in ROUTES: app.add_url_rule(path, view_func=fn, methods=methods)
  routes.forEach((r) => router[r.method](r.path, auth, r.handler))
  for _, route := range routes { router.Methods(route.Method).Path(route.Pattern).Handler(route.HandlerFunc) }
  function route(method, path, handler) { app[method]('/v1' + path, auth, handler) }  …  route('get', '/items', listItems)
  server.route(routes)                                             router.get(PATHS.items, listItems)

추출할 때 each() 가 등록하는 줄의 주소 · 메서드 · 처리 함수를 식으로 적어 두고, 그 식에 쓰인 이름이 어느 반복문이나 어느 함수의 인자에서 오는지 적는다.
그래프에서 Unrolled 가 표의 줄마다, 부르는 줄마다 값을 넣어 라우트 하나씩으로 만든다. 표가 든 파일은 그때 읽는다. 정규식을 쓰지 않는다."""
from __future__ import annotations

import os

from ..common import fault, is_test_file

_BOX = frozenset(("parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "await_expression", "await", "unary_expression", "literal_element", "element",
                  "type_conversion_expression", "expression_statement"))
_NAME = frozenset(("identifier", "shorthand_property_identifier", "this", "type_identifier", "property_identifier", "field_identifier", "shorthand_property_identifier_pattern", "package_identifier"))
_DOT = {"member_expression": ("object", "property"), "attribute": ("object", "attribute"), "selector_expression": ("operand", "field"), "qualified_type": ("package", "name")}
_PICK = {"subscript_expression": ("object", "index"), "subscript": ("value", "subscript"), "index_expression": ("operand", "index")}
_STR = frozenset(("string", "interpreted_string_literal", "raw_string_literal", "template_string", "concatenated_string"))
_FUNC = frozenset(("arrow_function", "function_expression", "function", "generator_function", "func_literal", "lambda"))
_DEFS = frozenset(("function_declaration", "method_definition", "function_definition", "method_declaration", "generator_function_declaration"))
_LIST = frozenset(("array", "list", "tuple", "set"))
_BLOCK = frozenset(("statement_block", "block", "statement_list", "switch_body"))
_COMP = frozenset(("list_comprehension", "generator_expression", "set_comprehension"))
_ROUND = frozenset(("forEach", "map", "flatMap", "each"))
_VERBS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
_ANY = frozenset(("ALL", "ANY", "USE", "*", ""))
# 표의 칸이 이름 없이 순서로만 적혔을 때, 꺼내는 이름의 뜻으로 고른다
_PATHS, _HOWS = frozenset(("path", "pattern", "url", "uri", "rule", "route", "endpoint", "addr", "address")), frozenset(("method", "methods", "verb", "verbs", "httpmethod"))
_DOES = frozenset(("handler", "handlerfunc", "handlerfn", "handle", "fn", "func", "function", "callback", "cb", "view", "viewfunc", "controller", "action", "h", "f", "do", "run", "serve", "exec"))
_MOST = 400                                                  # 등록하는 줄 하나에서 푸는 라우트의 상한


def _family(lang: str) -> str:
    return "js" if lang in ("javascript", "typescript", "tsx") else lang if lang in ("python", "go") else ""


class Exprs:
    """구문 나무의 식을 작은 목록으로: ["s", 글] ["v", 이름] ["g", 식, 칸] ["x", 식, 식] ["l", 식들, 줄, 타입] ["o", [[칸, 식]], 줄, 타입] ["f", 줄, 끝줄] ["c", 식, 인자들, 이름 붙은 인자] ["+", 식들] ["|", 식들] ["*", 식] ["n", 수] ["?"]"""

    def __init__(self, src: bytes, shift: int = 0):
        self.src, self.shift = src, shift

    def t(self, n) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else ""

    def line(self, n) -> int:
        return n.start_point[0] + 1 + self.shift

    def of(self, n, depth: int = 0) -> list:
        while n is not None and n.type in _BOX and n.named_children:
            n = n.named_children[0]
        if n is None or depth > 9:
            return ["?"]
        k, kids = n.type, [c for c in n.named_children if c.type != "comment"]
        if k in _STR:
            return self._string(n, depth)
        if k in _NAME:
            return ["v", self.t(n)]
        if k in _DOT:
            a, b = (n.child_by_field_name(x) for x in _DOT[k])
            return ["g", self.of(a, depth + 1), self.t(b).lstrip("#")] if a is not None and b is not None else ["?"]
        if k in _PICK:
            a, b = (self.of(n.child_by_field_name(x), depth + 1) for x in _PICK[k])
            return ["g", a, b[1]] if b[0] in ("s", "n") else ["x", a, b]
        if k in ("spread_element", "list_splat"):
            return ["*", self.of(next(iter(n.named_children), None), depth + 1)]
        if k in ("number", "integer", "int_literal"):
            return ["n", int(self.t(n))] if self.t(n).isdigit() else ["?"]
        if k in _FUNC:
            return ["f", self.line(n), n.end_point[0] + 1 + self.shift]
        if k in _LIST:
            return ["l", [self.of(c, depth + 1) for c in kids[:600]], self.line(n), ""]
        if k in ("object", "dictionary"):
            return ["o", [p for c in kids[:600] if (p := self._pair(c, depth + 1))], self.line(n), ""]
        if k in ("composite_literal", "literal_value"):
            return self._go_value(n, depth)
        if k in ("call_expression", "call", "new_expression"):
            f, args = n.child_by_field_name("function") or n.child_by_field_name("constructor"), n.child_by_field_name("arguments")
            two, named = [], {}
            for a in args.named_children if args is not None else ():
                if a.type == "keyword_argument":
                    named[self.t(a.child_by_field_name("name"))] = self.of(a.child_by_field_name("value"), depth + 1)
                elif a.type != "comment":
                    two.append(self.of(a, depth + 1))
            return ["c", self.of(f, depth + 1), two, named, self.line(n)]
        if k in ("binary_expression", "binary_operator", "boolean_operator"):
            op = n.child_by_field_name("operator")
            two = [self.of(n.child_by_field_name(x), depth + 1) for x in ("left", "right")]
            sign = op.type if op is not None else ""
            return ["+", two] if sign == "+" else ["|", two] if sign in ("||", "??", "or") else ["?"]
        if k == "ternary_expression":
            return ["|", [self.of(n.child_by_field_name(x), depth + 1) for x in ("consequence", "alternative")]]
        if k == "conditional_expression" and len(kids) == 3:
            return ["|", [self.of(kids[0], depth + 1), self.of(kids[2], depth + 1)]]
        return ["?"]

    def _string(self, n, depth: int) -> list:
        if n.type == "concatenated_string":
            return ["+", [self.of(c, depth + 1) for c in n.named_children]]
        raw = self.t(n)
        head = 0
        while head < len(raw) and raw[head] not in "\"'`":
            head += 1
        q = 3 if raw[head:head + 3] in ('"""', "'''") else 1
        holes = [c for c in n.named_children if c.type in ("interpolation", "template_substitution")]
        if not holes:
            return ["s", raw[head + q:len(raw) - q][:300]]
        out, at = [], n.start_byte + head + q
        for c in holes:
            if c.start_byte > at:
                out.append(["s", self.src[at:c.start_byte].decode("utf-8", "replace")])
            out.append(self.of(next(iter(c.named_children), None), depth + 1))
            at = c.end_byte
        if n.end_byte - q > at:
            out.append(["s", self.src[at:n.end_byte - q].decode("utf-8", "replace")])
        return ["+", out]

    def _pair(self, c, depth: int) -> list | None:
        if c.type == "pair":
            k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
            key = ["s", self.t(k)] if k.type in ("property_identifier", "number", "integer") else self.of(k.named_children[0] if k.type == "computed_property_name" and k.named_children else k, depth)
            return [key, self.of(v, depth)]
        if c.type == "shorthand_property_identifier":
            return [["s", self.t(c)], ["v", self.t(c)]]
        if c.type == "method_definition":
            return [["s", self.t(c.child_by_field_name("name"))], ["f", self.line(c), c.end_point[0] + 1 + self.shift]]
        if c.type in ("spread_element", "dictionary_splat"):
            return [["*"], self.of(next(iter(c.named_children), None), depth)]
        return None

    def _go_value(self, n, depth: int, kind: str = "") -> list:
        """[]Route{{"Index", "GET", "/", Index}} · Route{Method: "GET"} · map[string]http.HandlerFunc{"/x": h}. kind: 타입을 적지 않은 칸의 타입"""
        typ, body = (self.t(n.child_by_field_name("type")), n.child_by_field_name("body")) if n.type == "composite_literal" else (kind, n)
        rows, pairs, cell = [], [], typ.rpartition("]")[2].lstrip("*") if "]" in typ else ""

        def value(v):
            while v.type in ("literal_element", "element") and v.named_children:
                v = v.named_children[0]
            return self._go_value(v, depth + 1, cell) if v.type == "literal_value" else self.of(v, depth + 1)
        for c in body.named_children[:600] if body is not None else ():
            if c.type == "keyed_element" and len(c.named_children) == 2:
                k, v = c.named_children
                while k.type in ("literal_element", "element") and k.named_children:
                    k = k.named_children[0]
                pairs.append([["s", self.t(k)] if k.type in _NAME and not typ.startswith("map[") else self.of(k, depth + 1), value(v)])
            elif c.type != "comment":
                rows.append(value(c))
        return ["o", pairs, self.line(n), typ] if pairs else ["l", rows, self.line(n), typ]


def _braces(path: str) -> str:
    """/items/:id · /files/*rest → /items/{id} · /files/{rest}"""
    return "/".join("{" + s[1:] + "}" if s[:1] in (":", "*") and len(s) > 1 else s for s in path.split("/"))


def names(x) -> set:
    """식에 쓰인 맨 앞 이름들"""
    if not isinstance(x, list) or not x:
        return set()
    if x[0] == "v":
        return {x[1]}
    if x[0] == "g":
        return names(x[1])
    if x[0] == "o":
        return set().union(set(), *(names(k) | names(v) for k, v in x[1]))
    if x[0] == "c":
        return names(x[1]) | set().union(set(), *map(names, x[2])) | set().union(set(), *map(names, x[3].values()))
    if x[0] in ("l", "+", "|"):
        return set().union(set(), *map(names, x[1]))
    return names(x[1]) | names(x[2]) if x[0] == "x" else names(x[1]) if x[0] == "*" and len(x) > 1 else set()


def bound(pat) -> set:
    """묶는 꼴이 정하는 이름들"""
    if isinstance(pat, str):
        return {pat}
    return set().union(set(), *(bound(p[1] if pat[0] == "o" else p) for p in pat[1])) if pat else set()


class Spots(Exprs):
    """등록하는 줄을 감싼 것들: 반복문 · 앞에서 정한 변수 · 함수의 인자"""

    def pattern(self, n):
        """for 와 = 의 왼쪽: 이름 · [a, b] · { a, b: c }"""
        if n is None:
            return None
        if n.type in ("identifier", "shorthand_property_identifier_pattern"):
            return self.t(n) if self.t(n) != "_" else None
        if n.type in ("array_pattern", "pattern_list", "tuple_pattern", "list_pattern", "expression_list", "tuple"):
            kids = [self.pattern(c) for c in n.named_children]
            return kids[0] if n.type == "expression_list" and len(kids) == 1 else ["l", kids]
        if n.type == "object_pattern":
            out = []
            for c in n.named_children:
                if c.type == "shorthand_property_identifier_pattern":
                    out.append([self.t(c), self.t(c)])
                elif c.type == "object_assignment_pattern" and c.named_children:
                    out.append([self.t(c.named_children[0])] * 2)
                elif c.type == "pair_pattern":
                    out.append([self.t(c.child_by_field_name("key")), self.pattern(c.child_by_field_name("value"))])
            return ["o", out]
        if n.type in ("assignment_pattern", "required_parameter", "optional_parameter", "variable_declaration", "lexical_declaration", "typed_parameter", "default_parameter"):
            return self.pattern(n.child_by_field_name("left") or n.child_by_field_name("pattern") or n.child_by_field_name("name") or next(iter(n.named_children), None))
        return None

    def sets(self, s) -> list:
        """이 문장이 정하는 변수 [(꼴, 식)]"""
        k = s.type
        if k in ("expression_statement", "export_statement") and s.named_children:
            return self.sets(s.named_children[-1] if k == "export_statement" else s.named_children[0])
        if k in ("lexical_declaration", "variable_declaration"):
            return [(self.pattern(c.child_by_field_name("name")), c.child_by_field_name("value")) for c in s.named_children if c.type == "variable_declarator" and c.child_by_field_name("value") is not None]
        if k in ("assignment", "assignment_expression", "short_var_declaration", "assignment_statement"):
            a, b = s.child_by_field_name("left"), s.child_by_field_name("right")
            if a is None or b is None:
                return []
            if a.type == b.type == "expression_list":
                return [(self.pattern(x), y) for x, y in zip(a.named_children, b.named_children)] if len(a.named_children) == len(b.named_children) else []
            return [(self.pattern(a), b)]
        if k in ("var_declaration", "const_declaration", "var_spec_list"):
            return [x for c in s.named_children for x in self.sets(c)]
        if k in ("var_spec", "const_spec"):
            v = s.child_by_field_name("value")
            return [(self.pattern(s.child_by_field_name("name")), v.named_children[0] if v.type == "expression_list" and v.named_children else v)] if v is not None else []
        return []

    def _loop(self, up, n) -> list:
        """이 마디가 도는 것 [(꼴, 도는 것, 어떻게)]"""
        k = up.type
        if k in ("for_in_statement", "for_statement") and up.child_by_field_name("right") is not None:
            if n.id == up.child_by_field_name("right").id:
                return []
            op = up.child_by_field_name("operator")
            return [(self.pattern(up.child_by_field_name("left")), self.of(up.child_by_field_name("right")), "keys" if op is not None and op.type == "in" and k == "for_in_statement" else "")]
        if k == "for_statement":
            r = next((c for c in up.named_children if c.type == "range_clause"), None)
            return [(self.pattern(r.child_by_field_name("left")), self.of(r.child_by_field_name("right")), "range")] if r is not None and n.id != r.id else []
        if k in _COMP:
            return [(self.pattern(c.child_by_field_name("left")), self.of(c.child_by_field_name("right")), "") for c in reversed(up.named_children) if c.type == "for_in_clause" and c.id != n.id]
        if k in _FUNC and up.parent is not None and up.parent.type == "arguments" and up.parent.parent is not None:
            f = up.parent.parent.child_by_field_name("function")
            if f is not None and f.type == "member_expression" and self.t(f.child_by_field_name("property")) in _ROUND:
                ps, head = self.params(up), self.t(f.child_by_field_name("object"))
                if head in ("_", "lodash", "$", "R") and up.parent.named_children[0].id != up.id:
                    return [(["l", ps[:2]], self.of(up.parent.named_children[0]), "each")]
                return [(ps[0], self.of(f.child_by_field_name("object")), "")] if ps else []
        return []

    def params(self, fn) -> list:
        one = fn.child_by_field_name("parameter")
        ps = fn.child_by_field_name("parameters")
        return [self.pattern(one)] if one is not None else [self.pattern(c) for c in ps.named_children if c.type != "comment"] if ps is not None else []

    def around(self, node, need: set, stack: list) -> list:
        """안쪽부터 [{"let"|"each"|"fn": …}]. stack: 지금 읽는 함수들의 기록"""
        out, n, need, left = [], node, set(need), list(stack)
        while n.parent is not None and need:
            up = n.parent
            if up.type in _BLOCK:
                prev = n.prev_named_sibling
                while prev is not None:
                    for pat, val in reversed(self.sets(prev)):
                        if pat and bound(pat) & need:
                            be = self.of(val)
                            out.append({"let": pat, "be": be})
                            need = need - bound(pat) | names(be)
                    prev = prev.prev_named_sibling
            loops = self._loop(up, n)
            for pat, over, how in loops:
                if pat and bound(pat) & need:
                    out.append({"each": pat, "over": over, "by": how})
                    need = need - bound(pat) | names(over)
            if not loops and (up.type in _FUNC or up.type in _DEFS):
                line, end = up.start_point[0] + 1, up.end_point[0] + 1
                fn = next((f for f in reversed(left) if f["kind"] != "file" and f.get("end_line") == end and line <= f["line"] + 1 and f["line"] <= end), None)
                if fn is not None:
                    left = left[:left.index(fn)]
                    if set(fn["params"]) & need and not any("fn" in f for f in out):
                        out.append({"fn": fn["id"]})
                        need -= set(fn["params"])
            n = up
        return out


def each(ex, node, path=None, method=None, handler=None, mws=(), cfg=None, forced=False) -> dict | None:
    """등록하는 부름(node)의 주소 · 메서드 · 처리 함수를 식으로. 마디 대신 만들어 둔 식을 주어도 된다. 주소가 글자면 None (forced 가 아니면 그대로 읽는다)"""
    s = Spots(ex.src)
    of = lambda x: x if isinstance(x, list) else s.of(x) if x is not None else ["?"]
    x = {"cfg": of(cfg)} if cfg is not None else {"path": of(path), "method": of(method), "handler": of(handler), "mws": [of(m) for m in mws]}
    main = x.get("cfg") or x["path"]
    if main[0] in ("?", "f", "n") or not forced and (main[0] == "s" or not names(main) and main[0] not in ("l", "o")):
        return None
    need = set().union(*(names(v) for k, v in x.items() if k != "mws"), *(names(m) for m in x.get("mws", ())))
    x["frames"] = s.around(node, need, ex._fn_stack)
    return x


class Unrolled:
    def __init__(self, g, handlers):
        self.g, self.handlers, self.read = g, handlers, {}

    # ------------------------------------------------------------------ 파일의 이름 붙은 값
    def names_of(self, repo: str, file: str) -> dict:
        """{"vars": {이름: 마디}, "fields": {이름: 마디}, "ret": {함수: (마디, 인자들, 함수 마디)}, "default": 마디}"""
        k = (repo, file)
        if k in self.read:
            return self.read[k]
        out = self.read[k] = {"vars": {}, "fields": {}, "ret": {}, "default": None, "x": None}
        lang = (self.g.funcs.get(self.g.file_scope.get(k, "")) or {}).get("lang") or ""
        if not _family(lang):
            return out
        from .extract import _parser
        try:
            src = (self.g.root / repo / file).read_bytes()
            if len(src) > 1_500_000:
                return out
            root = _parser(lang).parse(src).root_node
        except (OSError, KeyError, ValueError):
            return out
        s = out["x"] = Spots(src)
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in ("lexical_declaration", "variable_declaration", "short_var_declaration", "var_declaration", "const_declaration") or n.type in ("assignment", "assignment_expression"):
                for pat, val in s.sets(n):
                    if isinstance(pat, str):
                        out["vars"].setdefault(pat, val)
                left = n.child_by_field_name("left") if n.type in ("assignment", "assignment_expression") else None
                if left is not None and left.type in ("member_expression", "attribute"):
                    name, right = s.t(left), n.child_by_field_name("right")
                    if name == "module.exports":
                        out["default"] = right
                    elif name.split(".")[0] in ("this", "self", "exports", "module"):
                        out["vars" if "exports" in name else "fields"].setdefault(name.split(".")[-1], right)
            elif n.type == "export_statement" and (v := n.child_by_field_name("value")) is not None:
                out["default"] = v
            elif n.type in ("public_field_definition", "field_definition"):
                name, v = n.child_by_field_name("name") or n.child_by_field_name("property"), n.child_by_field_name("value")
                if name is not None and v is not None:
                    out["fields"].setdefault(s.t(name), v)
            elif n.type == "return_statement" and n.named_children:
                f = n.parent
                while f is not None and f.type not in _DEFS and f.type not in _FUNC:
                    f = f.parent
                name = f.child_by_field_name("name") if f is not None else None
                if name is None and f is not None and f.parent is not None and f.parent.type == "variable_declarator":
                    name = f.parent.child_by_field_name("name")
                if name is not None:
                    v = n.named_children[0]
                    out["ret"].setdefault(s.t(name), (v.named_children[0] if v.type == "expression_list" and v.named_children else v, s.params(f), f))
            stack += reversed(n.named_children)
        return out

    def _in(self, at: tuple, name: str, field: bool = False):
        """이 파일에서 이 이름이 가리키는 식 (없으면 None)"""
        d = self.names_of(at[0], at[1])
        n = d["fields" if field else "vars"].get(name)
        return (d["x"].of(n), (at[0], at[1], at[2] if len(at) > 2 else "")) if n is not None else None

    def named(self, name: str, at: tuple):
        """이름 → (식, 어디). 이 파일 → 가져온 파일 → (Go) 같은 패키지의 다른 파일"""
        got = self._in(at, name)
        if got is not None and not (got[0][0] == "c" and got[0][1] == ["v", "require"]) and got[0] != ["v", name]:
            return got
        for repo, file, var in self.g._target_files(at[0], at[1], name)[:3]:
            if (repo, file) == at[:2]:
                continue
            d = self.names_of(repo, file)
            if var and (one := self._in((repo, file), var)) is not None:
                return one[0], (repo, file, "")
            if not var or var == "default":
                if d["default"] is not None:
                    x = d["x"].of(d["default"])
                    return (x, (repo, file, "")) if x != ["v", name] or (repo, file) != at[:2] else None
                return ["mod", repo, file], (repo, file, "")
        if at[1].endswith(".go"):
            top = at[1].rpartition("/")[0]
            for f in self.g.repo_files.get(at[0]) or ():
                if f != at[1] and f.endswith(".go") and f.rpartition("/")[0] == top and name in "\n".join(self.g._file_lines(at[0], f) or ()) and (got := self._in((at[0], f), name)) is not None:
                    return got[0], (at[0], f, "")
        return None

    # ------------------------------------------------------------------ 식 → 값
    def norm(self, x: list, env: dict, at: tuple, depth: int = 0) -> tuple:
        """식을 풀 수 있는 데까지 푼다 → (식, 그 식의 변수들, 적힌 곳)"""
        if depth > 14:
            return ["?"], env, at
        k, deep = x[0], depth + 1
        if k == "v":
            if x[1] in env:
                return env[x[1]]
            got = self.named(x[1], at)
            return self.norm(got[0], {}, got[1], deep) if got else (x, env, at)
        if k == "g":
            if x[1] in (["v", "this"], ["v", "self"]) and "this" not in env and "self" not in env:
                got = self._in(at, x[2], True)
                return self.norm(got[0], {}, got[1], deep) if got else (x, env, at)
            b, benv, bat = self.norm(x[1], env, at, deep)
            if b[0] == "mod":
                got = self._in((b[1], b[2]), x[2])
                if got is None:
                    return x, env, at
                y = self.norm(got[0], {}, (b[1], b[2], ""), deep)
                return y if y[0][0] in ("s", "l", "o", "f") else (x, env, at)
            got = self.pick(b, x[2], bat)
            if got is not None:
                return self.norm(got, benv, bat, deep)
            return (["g", b, x[2]], benv, bat) if b[0] in ("v", "g") and b != x[1] else (x, env, at)
        if k == "x":
            key = self.norm(x[2], env, at, deep)[0]
            if key[0] == "s":
                b, benv, bat = self.norm(x[1], env, at, deep)
                got = self.pick(b, key[1], bat)
                return self.norm(got, benv, bat, deep) if got is not None else (["via", key[1], x[1]], env, at)
            return x, env, at
        if k == "+":
            return ["s", "".join(self.said(p, env, at, deep) for p in x[1])], {}, at
        if k == "|":
            vals = [self.norm(p, env, at, deep) for p in x[1]]
            return next((v for v in vals if v[0][0] in ("s", "l", "o", "f")), vals[0])
        if k == "c":
            return self._call(x, env, at, deep)
        return x, env, at

    def said(self, p: list, env: dict, at: tuple, depth: int = 0) -> str:
        """주소의 한 조각. 읽지 못하는 것은 {이름} 으로 남긴다"""
        v, _e, _a = self.norm(p, env, at, depth)
        if v[0] in ("s", "n"):
            return str(v[1])
        last = v
        while last[0] in ("c", "x") and len(last) > 1 and isinstance(last[1], list):
            last = last[1]
        return "{" + str(last[2] if last[0] == "g" else last[1] if last[0] in ("v", "via") else "value") + "}"

    def _call(self, x: list, env: dict, at: tuple, deep: int) -> tuple:
        f, args = x[1], x[2]
        name, on = (f[2], f[1]) if f[0] == "g" else (f[1] if f[0] == "v" else "", None)
        low = str(name).lower()
        if low in ("tolowercase", "touppercase", "lower", "upper", "tolower", "toupper", "strip", "trim", "trimspace", "tostring", "string", "str"):
            y = self.norm(args[0] if args else on, env, at, deep) if args or on is not None else (["?"], env, at)
            return (["s", y[0][1].lower() if "lower" in low else y[0][1].upper() if "upper" in low else y[0][1].strip()], {}, at) if y[0][0] == "s" else (x, env, at)
        if low in ("freeze", "seal", "list", "tuple", "sorted", "reversed", "from", "handlerfunc", "of", "createroute") and args and low != "handlerfunc":          # Hono 의 createRoute({ method, path })
            return self.norm(args[0], env, at, deep)
        if low in ("filter", "sort", "reverse", "slice", "copy", "concat", "flat") and on is not None:
            y = self.norm(on, env, at, deep)
            more = [r for a in args if low == "concat" for r in self._flat(self.norm(a, env, at, deep))]
            return (["rows", [*self._flat(y), *more]], {}, at) if more else y
        if low in ("entries", "items") and (args or on is not None):
            y = self.norm(args[0] if args else on, env, at, deep)
            return (["rows", [(["pair", k, v], y[1], y[2]) for k, v in y[0][1]]], {}, at) if y[0][0] == "o" else (x, env, at)
        if low in ("keys", "values") and (args or on is not None):
            y = self.norm(args[0] if args else on, env, at, deep)
            return (["rows", [(k if low == "keys" else v, y[1], y[2]) for k, v in y[0][1]]], {}, at) if y[0][0] == "o" else (x, env, at)
        if low == "enumerate" and args:
            return ["rows", [(["pair", ["n", i], ["held", r]], {}, at) for i, r in enumerate(self._flat(self.norm(args[0], env, at, deep)))]], {}, at
        if low in ("join", "joinpath", "urljoin") and args:
            parts = [self.said(a, env, at, deep) for a in args]
            return ["s", "/".join([parts[0].rstrip("/"), *(p.strip("/") for p in parts[1:])])], {}, at
        if low == "sprintf" and args and (y := self.norm(args[0], env, at, deep)[0])[0] == "s":
            text = y[1]
            for a in args[1:]:
                i = text.find("%")
                if i < 0:
                    break
                text = text[:i] + self.said(a, env, at, deep) + text[i + 2:]
            return ["s", text], {}, at
        got = self._returned(f, args, env, at, deep) if name and low != "require" else None
        return got if got is not None and got[0][0] in ("s", "l", "o", "rows") else (x, env, at)

    def _returned(self, f: list, args: list, env: dict, at: tuple, deep: int):
        """값을 만들어 돌려주는 함수: getRoutes() · h.Routes()"""
        name = f[2] if f[0] == "g" else f[1]
        spots = [at[:2]] + [t[:2] for t in self.g._target_files(at[0], at[1], f[1][1] if f[0] == "g" and f[1][0] == "v" else name)[:3]]
        if at[1].endswith(".go"):
            spots += [(self.g.funcs[i]["repo"], self.g.funcs[i]["file"]) for i in self.g.by_name.get((at[0], name), ())[:4]]
        for repo, file in dict.fromkeys(spots):
            d = self.names_of(repo, file)
            if name in d["ret"]:
                node, ps, fn = d["ret"][name]
                here = {p: self.norm(a, env, at, deep) for p, a in zip(ps, args) if isinstance(p, str)}
                back = []
                s, need, n = d["x"], names(d["x"].of(node)), node
                for fr in s.around(node, need, ()):
                    back.append(fr)
                inside = next((f2["id"] for f2 in self.g.funcs_in_file(repo, file) if f2["name"] == name and f2["line"] <= fn.end_point[0] + 1 and f2.get("end_line") == fn.end_point[0] + 1), "")
                where = (repo, file, inside)
                for fr in reversed(back):
                    if "let" in fr:
                        was = here
                        here = dict(was)
                        self.bind(here, fr["let"], self.norm(fr["be"], was, where, deep))
                return self.norm(s.of(node), here, where, deep)
        return None

    def pick(self, b: list, key, at: tuple):
        """표의 한 줄에서 한 칸: r.path · row[1] · route.Pattern(순서로 적은 것)"""
        if b[0] == "o":
            got = [v for k, v in b[1] if k[0] in ("s", "n") and str(k[1]) == str(key)]
            return got[-1] if got else None
        if b[0] in ("l", "pair") and isinstance(key, int):
            items = b[1] if b[0] == "l" else b[1:]
            return items[key] if key < len(items) else None
        if b[0] == "c" and key in b[3]:
            return b[3][key]
        items = b[1] if b[0] == "l" else b[2] if b[0] == "c" else ()
        if not items or not isinstance(key, str):
            return None
        kind = str(b[3]).split(".")[-1].strip("[]*&") if b[0] == "l" else b[1][-1] if b[1][0] in ("v", "g") else ""
        for c in self.g.classes.get((at[0], kind)) or () if isinstance(kind, str) else ():
            order = list(c.get("fields") or ())
            if key in order and len(items) <= len(order):
                return items[order.index(key)] if order.index(key) < len(items) else None
        w = key.replace("_", "").lower()
        texts = [i for i in items if i[0] == "s"]
        if w in _HOWS:
            return next((i for i in items if i[0] == "s" and i[1].upper() in _VERBS or i[0] == "l" and i[1] and all(v[0] == "s" and v[1].upper() in _VERBS for v in i[1]) or i[0] == "g" and str(i[2]).startswith("Method")), None)
        if w in _DOES or w == "endpoint" and not any(t[1].startswith("/") for t in texts):
            return next((i for i in reversed(items) if i[0] in ("v", "g", "f", "c")), None)
        return next((t for t in texts if t[1].startswith("/")), None) if w in _PATHS else None

    # ------------------------------------------------------------------ 줄마다 · 부르는 곳마다
    def _flat(self, v: tuple) -> list:
        """목록의 줄들 [(식, 변수들, 곳)]. 펼친 것(...more)도 푼다"""
        x, env, at = v
        if x[0] == "rows":
            return x[1]
        out = []
        for r in x[1] if x[0] == "l" else ():
            out += self._flat(self.norm(r[1], env, at)) if r[0] == "*" and len(r) > 1 else [(r, env, at)]
        return out

    def _rows(self, v: tuple, how: str) -> list:
        x, env, at = v
        if x[0] == "o":
            pairs = [p for p in x[1] if p[0] != ["*"]]
            if how == "keys":
                return [(k, env, at) for k, _v in pairs]
            if how == "each":                                # _.forEach(표, (처리, 주소) => …)
                return [(["pair", v2, k], env, at) for k, v2 in pairs]
            return [(["pair", k, v2] if how == "range" else k, env, at) for k, v2 in pairs]
        rows = self._flat(v)
        if how in ("range", "each"):
            two = [(["n", i], r) if how == "range" else (r, ["n", i]) for i, r in enumerate(rows)]
            return [(["pair", a if isinstance(a, list) else ["held", a], b if isinstance(b, list) else ["held", b]], {}, at) for a, b in two]
        return rows

    def bind(self, env: dict, pat, v: tuple) -> None:
        x, venv, at = v
        if x[0] == "held":
            return self.bind(env, pat, x[1])
        if isinstance(pat, str):
            env[pat] = self.norm(x, venv, at)
        elif pat and pat[0] == "l":
            got = self.norm(x, venv, at)
            for i, p in enumerate(pat[1]):
                y = self.pick(got[0], i, got[2]) if p else None
                if y is not None:
                    self.bind(env, p, (y, got[1], got[2]))
        elif pat:
            got = self.norm(x, venv, at)
            for key, p in pat[1]:
                y = self.pick(got[0], key, got[2])
                if y is not None and p:
                    self.bind(env, p, (y, got[1], got[2]))

    def _callers(self, fid: str) -> list:
        """이 함수를 부르는 줄마다 {인자 이름: 값}"""
        g, fn = self.g, self.g.funcs[fid]
        ps = [p for p in fn["params"] if p not in ("self", "cls")]
        out = []
        for e in g.rev.get(fid, ()):
            c = g.calls[e["call_idx"]] if e.get("type") == "call" and e.get("call_idx") is not None else None
            if c is None or c.get("kind") == "inline" or is_test_file(e["file"]):
                continue
            who = g.funcs.get(c["caller"]) or {}
            at, env, pos = (who.get("repo") or fn["repo"], who.get("file") or e["file"], c["caller"]), {}, 0
            seen: set = set()
            for a in c["args"]:
                name = a.get("name") or (ps[pos] if pos < len(ps) else "")
                pos += not a.get("name")
                if name:
                    x = self._text(a["text"], who.get("lang") or fn["lang"], c, seen)
                    env[name.lstrip("*")] = self.norm(x, {}, at) if x[0] != "f" else (x, {}, at)
            out.append(({**self._given(fid, env, seen), **env}, c, at))
        return out

    def _given(self, fid: str, env: dict, seen: set) -> dict:
        """부르는 쪽이 주지 않은 인자의 기본값"""
        fn = self.g.funcs[fid]
        return {p: (self._text(d, fn["lang"], {"caller": fid, "line": fn["line"]}, seen), {}, (fn["repo"], fn["file"], fid)) for p, d in (fn.get("param_defaults") or {}).items() if p not in env and isinstance(d, str)}

    def _text(self, text: str, lang: str, c: dict, seen: set) -> list:
        """부름 기록에 글로 남은 인자 → 식. 그 자리에 적은 함수는 이름 없는 함수 가운데서 찾는다"""
        t = text.strip()
        if t.startswith(("function", "async ", "func(")) or "=>" in t.split("\n")[0] and t[:1] in "(_abcdefghijklmnopqrstuvwxyz":
            who = self.g.funcs.get(c["caller"]) or {}
            fs = [f for f in self.g.funcs_in_file(who.get("repo", ""), who.get("file", "")) if f["kind"] == "anon" and f["line"] >= c["line"] and f["id"] not in seen]
            f = min(fs, key=lambda f: f["line"], default=None)
            if f is None or f["line"] > c["line"] + 25:
                return ["?"]
            seen.add(f["id"])
            return ["f", f["line"], f["end_line"]]
        from .extract import _parser
        try:
            src = (("(" + t + ")") if _family(lang) == "js" else "package p\nvar _ = " + t if lang == "go" else t).encode("utf-8")
            root = _parser(lang).parse(src).root_node
        except (KeyError, ValueError):
            return ["?"]
        s = Spots(src, c["line"] - (2 if lang == "go" else 1))
        n = root
        while n is not None and n.type in ("program", "module", "source_file", "expression_statement", "var_declaration"):
            n = n.named_children[-1] if n.named_children else None
        if n is not None and n.type == "var_spec":
            n = n.child_by_field_name("value")
            n = n.named_children[0] if n is not None and n.type == "expression_list" and n.named_children else n
        return s.of(n)

    # ------------------------------------------------------------------ 처리 함수
    def _ref(self, text: str, at: tuple) -> list:
        g = self.g
        top, inside = g.funcs.get(g.file_scope.get(at[:2]) or ""), g.funcs.get(at[2]) if len(at) > 2 and at[2] else None
        if not top:
            return []
        if top["lang"] == "go":
            return (g.resolver.golang.handler(inside or top, text, False) or [])[:1]
        got = self.handlers._script(top, inside if inside and inside["kind"] not in ("file", "anon") else None, text)[0]
        name = text.split(".")[-1]
        if not got and name.replace("$", "_").isidentifier():
            own = [f["id"] for f in g.funcs_in_file(*at[:2]) if f["name"] == name]
            far = [f for f in g.by_name.get((at[0], name), ()) if not is_test_file(g.funcs[f]["file"])] if "." in text else []
            got = own[:1] or (far if len(far) == 1 else [])
        return got[:1]

    def text(self, x: list) -> str:
        if x[0] == "v":
            return x[1]
        if x[0] == "g":
            return f"{self.text(x[1])}.{x[2]}"
        return self.text(x[1]) if x[0] == "c" else x[1] if x[0] in ("via", "s") else ""

    def hand(self, v: tuple, depth: int = 0) -> tuple:
        """처리 자리에 적힌 것 → ([함수], [그것을 감싼 것 (이름, 파일)])"""
        x, env, at = v
        g = self.g
        if x[0] == "held":
            return self.hand(x[1], depth)
        if x[0] == "f":
            fs = [f["id"] for f in g.funcs_in_file(at[0], at[1]) if f["line"] == x[1] and f["kind"] != "file"]
            return ([f for f in fs if g.funcs[f].get("end_line") == x[2]] or fs)[:1], []
        if x[0] in ("v", "g"):
            return self._ref(self.text(x), at), []
        if x[0] in ("via", "s"):
            on = self.text(x[2]) if x[0] == "via" and x[2][0] in ("v", "g") else ""
            name = x[1].replace("#", ".").replace("@", ".").replace("::", ".").replace("\\", ".").split("/")[-1]
            return (self._ref(f"{on}.{name}", at) if on else []) or (self._ref(name, at) if name.replace(".", "_").isidentifier() else []), []
        if x[0] in ("l", "rows") and depth < 4:
            rows = self._flat(v)
            if not rows:
                return [], []
            ids, wraps = self.hand(self.norm(*rows[-1]), depth + 1)
            return ids, [m for r in rows[:-1] for m in self.guards(r)] + wraps
        spot = (at[0], at[1], at[2] if len(at) > 2 and at[2] else g.file_scope.get(at[:2], ""))
        if x[0] == "c" and depth < 5:
            for a in [*x[2], *x[3].values()]:
                y = self.norm(a, env, at) if a[0] != "*" else (["?"], env, at)
                ids, wraps = self.hand(y, depth + 1) if y[0][0] in ("v", "g", "f", "c", "l", "via") else ([], [])
                if ids:
                    return ids, [(self.text(x[1]), *spot[1:]), *wraps]
            made = self._ref(self.text(x[1]), at) if x[1][0] in ("v", "g") else []
            back = [b for f in made if (b := g._factory_returned(f))] if hasattr(g, "_factory_returned") else []
            return back[:1], []
        return [], []

    def guards(self, v: tuple) -> list:
        """미들웨어 자리에 적힌 것의 이름들 [(이름, 적은 파일)]"""
        x, env, at = self.norm(*v)
        if x[0] in ("l", "rows"):
            return [m for r in self._flat((x, env, at)) for m in self.guards(r)]
        if x[0] == "f" and v[0][0] in ("v", "g") and not names(v[0]) & set(v[1]):                 # 이 자리의 이름이 가리키는 함수
            x, at = v[0], v[2]
        elif x[0] == "f":
            f = next((f for f in self.g.funcs_in_file(at[0], at[1]) if (f["line"], f.get("end_line")) == (x[1], x[2])), None)
            return [(f["name"], at[1], self.g.file_scope.get(at[:2], ""))] if f else []
        t = self.text(x) if x[0] in ("v", "g", "c") else ""
        return [(t[:60], at[1], at[2] if len(at) > 2 and at[2] else self.g.file_scope.get(at[:2], ""))] if t else []

    def how(self, v: tuple) -> list:
        """메서드들. 못 읽으면 ANY"""
        x, env, at = v
        if x[0] in ("l", "rows"):
            got = [m for r in self._flat(v) for m in self.how(self.norm(*r))]
            return [m for m in dict.fromkeys(got) if m != "ANY"] or ["ANY"]
        t = x[1] if x[0] == "s" else str(x[2])[6:] if x[0] == "g" and str(x[2]).startswith("Method") else ""
        t = t.upper().strip()
        return ["DELETE"] if t == "DEL" else [t] if t in _VERBS or t == "WEBSOCKET" else ["ANY"]

    # ------------------------------------------------------------------ 풀기
    def worlds(self, r: dict) -> list:
        """이 등록이 도는 경우마다 변수의 값. (변수들, 그 줄을 적은 곳)"""
        at = (r["repo"], r["file"], r.get("at") or "")
        out = [({}, None)]
        for f in reversed(r["each"]["frames"]):
            new = []
            for env, src in out:
                if "let" in f:                               # handler = Logger(handler, …): 오른쪽은 바뀌기 전의 값으로 읽는다
                    one = dict(env)
                    self.bind(one, f["let"], self.norm(f["be"], env, at))
                    new.append((one, src))
                elif "fn" in f:
                    calls = self._callers(f["fn"])[:_MOST]
                    new += [({**env, **got}, (caller[1], c["line"])) for got, c, caller in calls] or [({**env, **self._given(f["fn"], {}, set())}, src)]
                else:
                    rows = self._rows(self.norm(f["over"], env, at), f["by"])[:_MOST]
                    if not rows:                             # 표를 읽지 못했다: 처리 함수를 알면 주소를 {이름} 으로 남긴다
                        new.append((env, src))
                    for row in rows:
                        one = dict(env)
                        self.bind(one, f["each"], row)
                        x = row[0][2] if row[0][0] == "pair" and f["by"] == "range" else row[0]
                        x = x[1][0] if x[0] == "held" else x
                        line = x[2] if x[0] in ("l", "o") else x[4] if x[0] == "c" else 0
                        new.append((one, (row[2][1], line) if line else src))
            out = new[:_MOST]
        return out

    def _one(self, r: dict, path: str, hows: list, hand: tuple, mws: list, src) -> list:
        path = path.strip()
        if " " in path and path.split(" ")[0] in _VERBS:                                          # Go 1.22: "GET /items"
            hows, path = [path.split(" ")[0]], path.split(" ", 1)[1].strip()
        if path[:1] == "{" and ("/" in path or r.get("sure")):
            path = "/" + path
        if not path.startswith("/") or not hand[0]:
            return []
        code = ""
        if src:
            ls = self.g._file_lines(r["repo"], src[0]) or []
            code = ls[src[1] - 1].strip()[:200] if 0 < src[1] <= len(ls) else ""
        one = {k: v for k, v in r.items() if k not in ("each", "handler_ref", "handler_qual", "handler_cls", "factory", "handler", "wraps", "slot", "only", "sure")}
        if "slot" in r:                                      # Go: 묶음의 앞 주소는 추출할 때 붙었다
            head = r["path"].removesuffix(r["slot"]) if r["slot"] else r["path"]
            path = head.rstrip("/") + _braces(path.replace("{$}", "").replace("...}", "}"))
        one["path"] = path
        one.update(handler_id=hand[0][0], handler_ref=self.g.funcs[hand[0][0]]["name"], more=[*mws, *hand[1]], code=code or r["code"], row=list(src) if src else None)
        return [{**one, "method": m} for m in (hows if hows != ["ANY"] or r["framework"] != "go" else [r["method"]])]

    def _from(self, r: dict) -> list:
        x, out = r["each"], []
        at = (r["repo"], r["file"], r.get("at") or "")
        for env, src in self.worlds(r):
            if "cfg" in x:
                got = self.norm(x["cfg"], env, at)
                for row in [got] if got[0][0] == "o" else self._flat(got)[:_MOST]:
                    out += self._config(r, self.norm(*row), src)
                continue
            got = self.norm(x["path"], env, at)
            paths = [y[0][1] for p in self._flat(got) if (y := self.norm(*p))[0][0] == "s"] if got[0][0] in ("l", "rows") else [got[0][1]] if got[0][0] == "s" else [self.said(x["path"], env, at)] if r.get("sure") else []
            if not paths:
                continue
            wraps = [m for w in x["mws"] for m in self.guards((w[1] if w[0] == "*" and len(w) > 1 else w, env, at))]
            for p in paths:
                out += self._one(r, p, self.how(self.norm(x["method"], env, at)), self.hand(self.norm(x["handler"], env, at)), wraps, src)
        return out

    def _config(self, r: dict, v: tuple, src) -> list:
        """hapi · Fastify 의 { method, path|url, handler, options|config|preHandler }"""
        x, env, at = v
        if x[0] != "o":
            return []
        cell = lambda b, *ks: next((self.norm(y, env, at) for k in ks if (y := self.pick(b, k, at)) is not None), None)
        opts = cell(x, "options", "config")
        box = opts[0] if opts and opts[0][0] == "o" else ["o", [], 0, ""]
        path, hand = cell(x, "path", "url"), cell(x, "handler") or cell(box, "handler")
        if path is None or path[0][0] != "s" or hand is None:
            return []
        hows = self.how(cell(x, "method") or (["?"], env, at))
        fast = self.pick(x, "url", at) is not None or r["framework"] == "fastify"
        mws = [m for k in ("onRequest", "preParsing", "preValidation", "preHandler", "beforeHandler") if (y := cell(x, k)) is not None for m in self.guards(y)]
        if not fast:
            mws += [m for m in [self._hapi_auth(r["repo"], cell(box, "auth"), box, at, env)] if m]
        out = self._one(r, path[0][1], hows, self.hand(hand), mws, src or (at[1], x[2]))
        return [{**o, "framework": "fastify" if fast else "hapi", "path": o["path"].replace("?}", "}")} for o in out]

    def _hapi_auth(self, repo: str, auth, box: list, at: tuple, env: dict):
        raw = self.pick(box, "auth", at)
        if raw is not None and auth and auth[0] == ["v", "false"] or raw == ["?"]:                 # auth: false
            return "public(auth:false)", at[1], ""
        if auth and auth[0][0] == "s":
            return f"auth({auth[0][1]})", at[1], ""
        if auth and auth[0][0] == "o":
            mode, way = self.pick(auth[0], "mode", at), self.pick(auth[0], "strategy", at) or self.pick(auth[0], "strategies", at)
            if mode in (["s", "try"], ["s", "optional"]):
                return "optional_auth(mode:try)", at[1], ""
            return f"auth({way[1] if way and way[0] == 's' else 'strategy'})", at[1], ""
        c = next((c for c in self.g.calls_in_repo(repo) if c["name"] == "default" and (c.get("recv") or "").endswith(".auth") and c["args"]), None)
        return (f"auth(default:{c['args'][0]['text'].strip(chr(34) + chr(39) + '`')[:40]})", at[1], "") if c is not None else None

    def run(self) -> list:
        """등록 기록을 푼 것. 풀지 못한 것은 버린다 — 주소나 처리 함수를 모르는 라우트다"""
        out, n = [], 0
        for r in self.g.repo_routes:
            if not r.get("each"):
                out.append(r)
                continue
            before = len(out)
            try:
                got = self._from(r)
            except (KeyError, IndexError, TypeError, ValueError, AttributeError, RecursionError) as ex:
                if os.environ.get("CA_DEBUG_UNROLL"):
                    raise
                fault("표로 등록한 라우트", ex, r)
                got = []
            seen: set = set()
            for o in got:
                k = (o["method"], o["path"], o["handler_id"])
                if k not in seen:
                    seen.add(k)
                    out.append(o)
                    n += 1
            if len(out) == before and not r.get("only"):
                out.append(r)
        if n:
            print(f"[graph] 표 · 도우미 함수로 등록한 라우트 {n}개")
        self.read = {}
        return out
