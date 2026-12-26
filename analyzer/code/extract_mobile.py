"""Kotlin(.kt/.kts: Android, Spring Boot Kotlin) / Swift(.swift: iOS, Vapor) 추출기.

FileExtractor 에 visit_kotlin / visit_swift 를 붙인다. 결과 형식(함수/호출/대입/클래스/어노테이션)은
Java 추출과 같아서 이후 단계(그래프, 경로 추적, Spring 진입점, 인증 판정)를 그대로 쓴다.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from . import each
from .extract import FileExtractor, _strip_quotes, _t

KOTLIN_CLASS = {"class_declaration", "object_declaration", "companion_object", "interface_declaration"}
SWIFT_CLASS = {"class_declaration", "protocol_declaration"}
IDENT = {"identifier", "simple_identifier"}


def _first(node: Node, types) -> Node | None:
    return next((c for c in node.children if c.type in types), None)


def _call_parts(self: FileExtractor, n: Node):
    """call_expression → (이름, 수신자 노드, [인자 노드], [인자 이름], 생성자 여부)"""
    kids = n.children
    if not kids:
        return "", None, [], [], False
    callee = kids[0]
    suffix = next((c for c in kids[1:] if c.type == "call_suffix"), None)
    # tree-sitter-kotlin 1.x: call_expression 바로 아래에 value_arguments / annotated_lambda
    parts_src = suffix.children if suffix is not None else kids[1:]
    args, names = [], []
    if parts_src:
        for part in parts_src:
            if part.type == "value_arguments":
                for va in part.named_children:
                    if va.type != "value_argument":
                        continue
                    label = None
                    lab = _first(va, ("value_argument_label",))
                    if lab is not None:
                        label = _t(lab, self.src).strip()
                    named = [c for c in va.named_children if c.type not in ("value_argument_label",)]
                    if len(named) >= 2 and named[0].type in IDENT and any(c.type == "=" for c in va.children):
                        label = _t(named[0], self.src)
                        named = named[1:]
                    if named:
                        args.append(named[-1])
                        names.append(label)
            elif part.type in ("annotated_lambda", "lambda_literal"):
                args.append(part)
                names.append(None)
    recv, name = None, ""
    if callee.type == "navigation_expression":
        nsuf = next((c for c in callee.children if c.type == "navigation_suffix"), None)
        target = callee.children[0]
        if nsuf is not None:
            idn = next((c for c in nsuf.children if c.type in IDENT), None)
        else:                                   # kotlin 1.x: [대상, ".", 이름]
            idn = next((c for c in reversed(callee.children[1:]) if c.type in IDENT), None)
        name = _t(idn, self.src) if idn is not None else ""
        recv = target
    elif callee.type in IDENT:
        name = _t(callee, self.src)
    elif callee.type == "call_expression":
        # f()() 같은 경우: 안쪽 호출의 이름
        name = _call_parts(self, callee)[0]
    else:
        name = _t(callee, self.src).split(".")[-1][:60]
    ctor = bool(re.match(r"^[A-Z]", name or "")) and (recv is None or re.fullmatch(r"[a-z_][\w]*(\.[a-z_]\w*)*", _t(recv, self.src) or "") is not None)
    return name, recv, args, names, ctor


def _annotations(self: FileExtractor, node: Node | None) -> list[dict]:
    out = []
    if node is None:
        return out
    mods = node if node.type in ("modifiers", "parameter_modifiers") else _first(node, ("modifiers",))
    if mods is None:
        return out
    for a in mods.children:
        if a.type != "annotation":
            continue
        txt = _t(a, self.src)
        m = re.match(r"@(?:\w+:)?([\w.]+)", txt)
        if not m:
            continue
        name = m.group(1).split(".")[-1]
        args, kv = [], {}
        inv = None
        for d in _walk(a):
            if d.type == "value_arguments":
                inv = d
                break
        if inv is not None:
            for va in inv.named_children:
                if va.type != "value_argument":
                    continue
                named = va.named_children
                if len(named) >= 2 and named[0].type in IDENT and any(c.type == "=" for c in va.children):
                    kv[_t(named[0], self.src)] = _anno_val(self, named[-1])
                elif named:
                    args.append(_anno_val(self, named[-1]))
        out.append({"name": name, "args": args, "kv": kv, "line": a.start_point[0] + 1})
    return out


def _anno_val(self, n: Node):
    t = _t(n, self.src).strip()
    m = re.match(r"^(?:arrayOf|listOf)\((.*)\)$", t, re.S) or re.match(r"^\[(.*)\]$", t, re.S)
    if m:
        return [_strip_quotes(x) for x in re.split(r"\s*,\s*", m.group(1)) if x.strip()]
    return _strip_quotes(t)


def _walk(n: Node):
    st = [n]
    while st:
        x = st.pop()
        yield x
        st.extend(reversed(x.children))


def _type_name(self, n: Node | None) -> str:
    if n is None:
        return ""
    return self.clean_type(_t(n, self.src).split("<")[0].rstrip("?!"))


def _params_kotlin(self, fnode: Node):
    params, ptypes, pannos = [], {}, []
    plist = _first(fnode, ("function_value_parameters",))
    if plist is None:
        return params, ptypes, pannos
    pend = []
    for c in plist.children:
        if c.type == "parameter_modifiers":
            pend = [a["name"] for a in _annotations(self, c)]
        elif c.type == "parameter":
            idn = _first(c, IDENT)
            ty = _first(c, ("user_type", "nullable_type", "function_type"))
            pn = _t(idn, self.src)
            params.append(pn)
            ptypes[pn] = _type_name(self, ty)
            pannos.append(pend)
            pend = []
    return params, ptypes, pannos


def _params_swift(self, fnode: Node):
    params, ptypes, pannos = [], {}, []
    for c in fnode.children:
        if c.type != "parameter":
            continue
        ids = [x for x in c.children if x.type == "simple_identifier"]
        if not ids:
            continue
        pn = _t(ids[-1], self.src)
        ty = next((x for x in c.children if x.type in ("user_type", "optional_type", "array_type", "dictionary_type")), None)
        params.append(pn)
        ptypes[pn] = _type_name(self, ty)
        pannos.append([])
    return params, ptypes, pannos


def _var_and_value(self, node: Node):
    """property_declaration → (이름, 타입, 값 노드)"""
    name, vtype, value = "", "", None
    seen_eq = False
    for c in node.children:
        if c.type == "variable_declaration":           # kotlin
            idn = _first(c, IDENT)
            name = _t(idn, self.src)
            vtype = _type_name(self, _first(c, ("user_type", "nullable_type")))
        elif c.type == "pattern" and not name:           # swift
            idn = _first(c, ("simple_identifier",))
            name = _t(idn if idn is not None else c, self.src)
        elif c.type == "type_annotation":
            vtype = _type_name(self, _first(c, ("user_type", "optional_type")))
        elif c.type == "=":
            seen_eq = True
        elif seen_eq and c.is_named and value is None:
            value = c
    if value is None:
        v = node.child_by_field_name("value")
        if v is not None:
            value = v
    return name, vtype, value


def _kt_up(self, n: Node, name: str) -> None:
    """부모 생성자나 다른 생성자를 부르는 것: : Base(q) · : this(q, 1)"""
    al = _first(n, ("value_arguments",))
    args = [a for a in al.named_children if a.type == "value_argument"] if al is not None else []
    if args:
        self.add_call(n, name, "", [a.named_children[-1] for a in args if a.named_children], kind="new")


def _kt_born(self, node: Node, pc: Node | None, body: Node | None, cls: dict) -> None:
    """class Job(private val cmd: String, note: String) : Base(cmd) { init { … } } 의 생성자. 필드의 값과 init 안의 코드도 여기에 속한다"""
    ps = [p for p in _walk(pc) if p.type == "class_parameter"] if pc is not None else []
    first = next((c for c in body.named_children if c.type == "anonymous_initializer"), None) if body is not None else None
    if not ps and first is None:
        return
    held = [(_t(idn, self.src), idn, any(c.type in ("val", "var") for c in p.children)) for p in ps if (idn := _first(p, IDENT)) is not None]
    types = {_t(_first(p, IDENT), self.src): _type_name(self, _first(p, ("user_type", "nullable_type"))) for p in ps if _first(p, IDENT) is not None}
    fn = self._born(pc if pc is not None else first, held, types, pc if pc is not None else first)
    self.__dict__.setdefault("_kt_made", {})[id(cls)] = fn
    self._fn_stack.append(fn)
    for x in (y for d in node.children if d.type in ("delegation_specifiers", "delegation_specifier") for y in _walk(d) if y.type == "constructor_invocation"):
        _kt_up(self, x, "super")
    self._fn_stack.pop()


def _norm_target(self, t: str) -> str:
    t = t.strip()
    for p in ("this.", "self."):
        if t.startswith(p):
            return "this." + t[len(p):]
    return t


_ANNO_TXT = re.compile(r"@(?:\w+:)?([\w.]+)(?:\s*\(((?:[^()]|\([^()]*\))*)\))?")


def _annos_from_text(txt: str, line: int) -> list[dict]:
    """파서가 클래스와 분리해 버린 어노테이션(import 뒤 annotated_expression)을 텍스트로 해석"""
    out = []
    for m in _ANNO_TXT.finditer(txt):
        args, kv = [], {}
        for part in re.split(r",(?![^()\[\]]*[)\]])", m.group(2) or ""):
            part = part.strip()
            if not part:
                continue
            km = re.match(r"^(\w+)\s*=\s*(.+)$", part, re.S)
            val = km.group(2) if km else part
            am = re.match(r"^(?:arrayOf|listOf)?\s*[\[(](.*)[\])]$", val.strip(), re.S)
            v = [_strip_quotes(x) for x in re.split(r"\s*,\s*", am.group(1)) if x.strip()] if am else _strip_quotes(val)
            if km:
                kv[km.group(1)] = v
            else:
                args.append(v)
        out.append({"name": m.group(1).split(".")[-1], "args": args, "kv": kv, "line": line})
    return out


def visit_mobile(self: FileExtractor, node: Node):
    ty = node.type
    kot = self.family == "kotlin"
    if kot and ty == "annotated_expression" and node.next_sibling is not None and             node.next_sibling.type in KOTLIN_CLASS | {"function_declaration"} and not self._fn_stack[1:]:
        self._pending_annos = getattr(self, "_pending_annos", []) + _annos_from_text(_t(node, self.src), node.start_point[0] + 1)
        return
    if (kot and ty in KOTLIN_CLASS) or (not kot and ty in SWIFT_CLASS):
        nm = _first(node, ("type_identifier", "identifier", "simple_identifier", "user_type"))
        name = _t(nm, self.src) if nm is not None else ("Companion" if ty == "companion_object" else "")
        bases = []
        for d in node.children:
            if d.type in ("delegation_specifiers", "inheritance_specifier", "delegation_specifier"):
                for u in _walk(d):
                    if u.type in ("user_type",):
                        bases.append(_type_name(self, u))
        kind = "interface" if ty in ("interface_declaration", "protocol_declaration") or \
            (node.children and _t(node.children[0], self.src) in ("interface", "protocol")) else \
            "annotation" if kot and nm is not None and b"annotation class" in self.src[node.start_byte:nm.start_byte] else "class"
        cls = {"name": name, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1, "kind": kind,
               "bases": [b for b in bases if b], "fields": {}, "field_annos": {},
               "annotations": getattr(self, "_pending_annos", []) + _annotations(self, node), "methods": [], "end_line": node.end_point[0] + 1}
        self._pending_annos = []
        if kot and nm is not None and b"enum" in self.src[node.start_byte:nm.start_byte].split():
            cls["kind"] = "enum"
        self.classes.append(cls)
        self._cls_stack.append(cls)
        # 주 생성자 프로퍼티 (class A(private val repo: Repo))
        pc = _first(node, ("primary_constructor",))
        body = _first(node, ("class_body", "enum_class_body", "protocol_body"))
        if kot and cls["kind"] == "class":
            _kt_born(self, node, pc, body, cls)
        if pc is not None:
            for p in _walk(pc):
                if p.type == "class_parameter":
                    idn = _first(p, IDENT)
                    if idn is not None:
                        cls["fields"][_t(idn, self.src)] = _type_name(self, _first(p, ("user_type", "nullable_type")))
                        self._field_holds(cls, _t(idn, self.src), _first(p, ("user_type", "nullable_type")), p)
                        pa = _annotations(self, p)          # @Value("${app.x}") private val dir: String
                        if pa:
                            cls["field_annos"][_t(idn, self.src)] = pa
        if body is not None:
            self.visit_children(body, self.visit_mobile)
        self._cls_stack.pop()
        self.__dict__.setdefault("_kt_made", {}).pop(id(cls), None)
        return
    if ty == "anonymous_initializer" and self._cls_stack and (born := self.__dict__.get("_kt_made", {}).get(id(self._cls_stack[-1]))):         # init { … }
        self._fn_stack.append(born)
        self.visit_children(node, self.visit_mobile)
        self._fn_stack.pop()
        return
    if ty in ("function_declaration", "secondary_constructor", "init_declaration", "protocol_function_declaration"):
        idn = _first(node, IDENT)
        name = _t(idn, self.src) if idn is not None and ty == "function_declaration" else ("init" if ty != "function_declaration" else "")
        params, ptypes, pannos = (_params_kotlin if kot else _params_swift)(self, node)
        fn = self.new_function(name or "<anon>", node, params, kind="method" if self._cls_stack else "function",
                               annotations=getattr(self, "_pending_annos", []) + _annotations(self, node),
                               param_types=ptypes, param_annos=pannos)
        self._pending_annos = []
        rt = None
        seen_colon = False
        for c in node.children:
            if c.type in (":", "->"):
                seen_colon = True
            elif seen_colon and c.type in ("user_type", "nullable_type", "optional_type"):
                rt = c
                break
        if rt is not None:
            fn["ret"] = _type_name(self, rt)
        body = _first(node, ("function_body", "block") if ty == "secondary_constructor" else ("function_body",))
        fn["has_body"] = body is not None
        if ty == "secondary_constructor" and (up := _first(node, ("constructor_delegation_call",))) is not None:
            self._fn_stack.append(fn)
            _kt_up(self, up, "this" if _t(up, self.src).startswith("this") else "super")
            self._fn_stack.pop()
        if body is not None:
            self._fn_stack.append(fn)
            # kotlin 식 본문: fun f(x) = expr
            if kot and body.children and body.children[0].type == "=":
                expr = next((c for c in body.children if c.is_named), None)
                if expr is not None:
                    self.add_assign("<return>", expr, expr.start_point[0] + 1)
            self.visit_children(body, self.visit_mobile)
            self._fn_stack.pop()
        return
    if ty == "property_declaration":
        name, vtype, value = _var_and_value(self, node)
        many = next((c for c in node.named_children if c.type == "multi_variable_declaration"), None)
        if many is not None and value is None:               # val (a, b) = Pair(cmd, 1)
            value = next((c for c in reversed(node.named_children) if c is not many), None)
        if many is not None and value is not None:
            for nm in each.names_in(many, self.src):
                self._turn(nm, value, node.start_point[0] + 1)
        if name:
            if self._cls_stack and (not self._fn_stack or self._fn_stack[-1].get("kind") == "file"):
                cls = self._cls_stack[-1]
                cls["fields"][name] = vtype
                annos = _annotations(self, node)
                if annos:
                    cls["field_annos"][name] = annos
                if value is not None and value.type in ("string_literal", "line_string_literal") and "$" not in _t(value, self.src):
                    cls.setdefault("consts", {})[name] = _t(value, self.src)[:300]
                if value is not None and (born := self.__dict__.get("_kt_made", {}).get(id(cls))):           # class Job(q: String) { val cmd = q.trim() }
                    self._fn_stack.append(born)
                    self.add_assign("this." + name, value, node.start_point[0] + 1)
                    self.visit_children(node, self.visit_mobile)
                    self._fn_stack.pop()
                    return
            else:
                self.add_assign(name, value, node.start_point[0] + 1, vtype)
        self.visit_children(node, self.visit_mobile)
        return
    if ty == "assignment":
        named = node.named_children
        if len(named) >= 2:
            tgt = self._bare(named[0])
            self.add_assign(_norm_target(self, tgt), named[-1], node.start_point[0] + 1)
            m = re.match(r"^(.*)\.(\w+)$", tgt.strip())
            if m and m.group(2) in ("arguments", "launchPath", "executableURL", "innerHTML", "currentDirectoryPath", "environment"):
                self.add_call(node, "=" + m.group(2), m.group(1), [named[-1]], kind="assign")
        self.visit_children(node, self.visit_mobile)
        return
    if (kot and ty == "jump_expression" and _t(node, self.src).startswith("return")) or ty == "return_expression" or \
            (not kot and ty == "control_transfer_statement" and _t(node, self.src).startswith("return")):
        expr = next((c for c in node.children if c.is_named), None)
        if expr is not None and self._fn_stack and self._fn_stack[-1].get("kind") != "file":
            self.add_assign("<return>", expr, node.start_point[0] + 1)
        self.visit_children(node, self.visit_mobile)
        return
    if ty == "for_statement":
        named = [c for c in node.children if c.is_named]
        var = next((c for c in named if c.type in ("variable_declaration", "multi_variable_declaration", "pattern")), None)
        coll = next((c for c in named if c is not var and c.type not in ("control_structure_body", "statements",
                                                                            "type_annotation", "where_clause")), None)
        if var is not None and coll is not None:
            own, nums = each.keyed(node, var, coll, "kotlin", self.src), each.numbered(var, coll, "kotlin", self.src)
            for nm in each.names_in(var, self.src) or [_t(var, self.src)]:
                self._turn(nm, coll, node.start_point[0] + 1, keys=nm in own, num=nm in nums)
    if ty == "call_expression":
        name, recv, args, names, ctor = _call_parts(self, node)
        inner = node.children[0] if kot and node.children and node.children[0].type == "call_expression" and args and all(a.type in ("annotated_lambda", "lambda_literal") for a in args) else None
        if inner is not None:                                # run(x) { y -> … }: 해석기는 run(x) 와 { … } 를 두 번의 부르기로 나눠 놓는다
            _n, recv, more, said, _c = _call_parts(self, inner)
            args, names = [*more, *args], [*said, *names]
            self.__dict__.setdefault("_kt_joined", set()).add(self.cid(inner))
        if name and self.cid(node) not in self.__dict__.get("_kt_joined", ()):
            self.add_call(node, name, "new" if ctor else _t(recv, self.src) if recv is not None else "", args,
                          kind="new" if ctor else "call", arg_names=names)
            if kot and args and (args[-1].type in ("annotated_lambda", "lambda_literal", "callable_reference") or "::" in _t(args[-1], self.src)[:40]) and \
                    (at := recv if recv is not None else _whole_parts(self, node)[1]) is not None:
                self._hand(name, at, args[-1:])
            # Vapor: app.get("a", ":id") { req in ... } / routes.post("x", use: handler)
            rt = _t(recv, self.src) if recv is not None else ""
            if kot and name in ("get", "post", "put", "patch", "delete", "head", "options", "webSocket", "sse") and \
                    b"io.ktor" in self.src and self._ktor_route(node, name, args):
                return
            if not kot and name in ("get", "post", "put", "patch", "delete", "on") and \
                    re.search(r"(?i)^(app|routes|router|r|api|protected|grouped|group|\w+\.grouped\(.*\))$|grouped\(", rt):
                segs = [_strip_quotes(_t(a, self.src)) for a, nm in zip(args, names) if nm is None and a.type in
                        ("line_string_literal", "string_literal")]
                handler = next((a for a, nm in zip(args, names) if nm == "use"), None)
                lam = next((a for a in args if a.type in ("lambda_literal", "annotated_lambda")), None) or \
                    next((c for c in node.children if c.type == "call_suffix" for c in c.children if c.type == "lambda_literal"), None)
                path = "/" + "/".join(s0.strip("/") for s0 in segs if s0)
                path = re.sub(r":(\w+)", r"{\1}", path)
                if lam is not None:
                    fn = self.new_function(f"route_{name}_{path}", lam, ["req"], kind="anon")
                    fn["param_types"] = {"req": "Request"}
                    self._fn_stack.append(fn)
                    self.visit_children(lam, self.visit_mobile)
                    self._fn_stack.pop()
                    self.routes.append({"framework": "vapor", "method": name.upper() if name != "on" else "ANY", "path": path,
                                        "handler_id": fn["id"], "file": self.rel, "line": node.start_point[0] + 1,
                                        "code": self.code_line(node.start_point[0] + 1), "repo": self.repo, "middlewares": []})
                    return
                if handler is not None:
                    self.routes.append({"framework": "vapor", "method": name.upper(), "path": path,
                                        "handler_ref": _t(handler, self.src).split(".")[-1].split("(")[0],
                                        "file": self.rel, "line": node.start_point[0] + 1,
                                        "code": self.code_line(node.start_point[0] + 1), "repo": self.repo, "middlewares": []})
    self.visit_children(node, self.visit_mobile)


_KSTR = ("line_string_literal", "string_literal", "multi_line_string_literal")


def _ktor_route(self: FileExtractor, node: Node, name: str, args: list) -> bool:
    """Ktor 라우팅 DSL: routing { route("/a") { authenticate("jwt") { get("/b") { … } } } }
    람다를 진입점 함수로, 바깥 route() 를 경로 prefix 로, authenticate{} 를 미들웨어로 기록"""
    lam = next((a for a in args if a.type in ("lambda_literal", "annotated_lambda")), None)
    if lam is None:
        return False
    segs = [_strip_quotes(_t(a, self.src)) for a in args if a.type in _KSTR]
    callee = node.children[0] if node.children else None
    if not segs and callee is not None and callee.type == "call_expression":
        _n, _r, a2, _nm, _c = _call_parts(self, callee)
        segs = [_strip_quotes(_t(a, self.src)) for a in a2 if a.type in _KSTR]
    prefix, mws = [], []
    par = node.parent
    while par is not None:
        if par.type == "call_expression":
            pn, _r, pa, pnames, _c = _call_parts(self, par)
            if par.children and par.children[0].type == "call_expression":
                # tree-sitter-kotlin: authenticate("x", optional = true) { … } = call(call(authenticate, 인자), 람다)
                _n2, _r2, pa2, pn2, _c2 = _call_parts(self, par.children[0])
                pa, pnames = list(pa2) + list(pa), list(pn2) + list(pnames)
            if pn == "route":
                prefix += [_strip_quotes(_t(a, self.src)) for a in pa if a.type in _KSTR]
            elif pn == "authenticate":
                cfg = [_strip_quotes(_t(a, self.src)) for a in pa if a.type in _KSTR]
                opt = any(nm2 == "optional" and _t(a, self.src).strip() == "true" for a, nm2 in zip(pa, pnames))
                mws.append(("optional_auth" if opt else "authenticate") + (f"({','.join(cfg)})" if cfg else ""))
        par = par.parent
    path = "/" + "/".join(s.strip("/") for s in list(reversed(prefix)) + segs if s.strip("/"))
    path = re.sub(r"\{(\w+)\??\}", r"{\1}", path)
    fn = self.new_function(f"route_{name}_{path}", lam, ["call"], kind="anon")
    self._fn_stack.append(fn)
    self.visit_children(lam, self.visit_mobile)
    self._fn_stack.pop()
    line = node.start_point[0] + 1
    self.routes.append({"framework": "ktor", "method": name.upper() if name not in ("webSocket", "sse") else "WS", "path": path,
                        "handler_id": fn["id"], "file": self.rel, "line": line, "code": self.code_line(line),
                        "repo": self.repo, "middlewares": mws})
    return True


FileExtractor._ktor_route = _ktor_route


def _whole_parts(self: FileExtractor, n: Node):
    """_call_parts 와 같되, 괄호 뒤에 붙인 람다까지 한 부르기로 읽는다: ids.joinToString(",") { it.trim() }"""
    got = _call_parts(self, n)
    kids = n.children
    if len(kids) > 1 and kids[0].type == "call_expression" and kids[1].type == "annotated_lambda":
        name, recv, args, names, ctor = _call_parts(self, kids[0])
        return name, recv, args + got[2], names + got[3], ctor
    return got


def _call_name_mobile(self: FileExtractor, n: Node):
    if n.type != "call_expression":
        return None
    name, recv, args, names, ctor = _whole_parts(self, n)
    if not name:
        return "", []
    parts = [] if ctor else [(recv, "recv")]
    for a in args:
        parts.append((a, "args"))
    return name, parts


FileExtractor.visit_kotlin = visit_mobile
FileExtractor.visit_swift = visit_mobile
FileExtractor.visit_mobile = visit_mobile
FileExtractor._call_name_mobile = _call_name_mobile


def nav_member(n: Node):
    """navigation_expression 의 멤버 이름 노드 (obj.prop 의 prop)"""
    nsuf = next((c for c in n.children if c.type == "navigation_suffix"), None)
    if nsuf is not None:
        return next((c for c in nsuf.children if c.type in IDENT), None)
    return next((c for c in reversed(n.children[1:]) if c.type in IDENT), None)


FileExtractor._nav_member = staticmethod(nav_member)
