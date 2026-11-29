"""Go(.go: net/http, gin, echo, chi, fiber) / C#(.cs: ASP.NET Core MVC·Minimal API) / Ruby(.rb: Rails, Sinatra) 추출기.

FileExtractor 에 visit_go / visit_csharp / visit_ruby 를 붙인다. 결과 형식(함수/호출/대입/클래스/어노테이션/라우트)은
다른 언어와 같아서 이후 단계(그래프, 경로 추적, 진입점, 인증 판정)를 그대로 쓴다.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from .extract import FileExtractor, _strip_quotes, _t

_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


def _named(n: Node | None) -> list[Node]:
    return [c for c in n.named_children] if n is not None else []


def _first(node: Node | None, types) -> Node | None:
    if node is None:
        return None
    return next((c for c in node.children if c.type in types), None)


def _walk(n: Node):
    st = [n]
    while st:
        x = st.pop()
        yield x
        st.extend(reversed(x.children))


def _lit(self, n: Node | None) -> str | None:
    """문자열 리터럴이면 내용, 아니면 None"""
    if n is None:
        return None
    if n.type in ("interpreted_string_literal", "raw_string_literal", "string_literal", "verbatim_string_literal",
                  "raw_string_literal", "string", "simple_symbol", "symbol", "delimited_symbol"):
        if n.type == "string" and any(c.type == "interpolation" for c in n.children):
            return None
        if n.type == "string_literal" and any(c.type == "interpolation" for c in n.children):
            return None
        t = _t(n, self.src).strip()
        if n.type in ("simple_symbol",):
            return t.lstrip(":")
        t = re.sub(r'^@?"|"$|^`|`$|^\'|\'$', "", t)
        return t
    if n.type == "interpolated_string_expression":
        return None
    return None


# =========================================================================== Go
def _go_params(self, plist: Node | None):
    params, ptypes = [], {}
    for p in _named(plist):
        if p.type not in ("parameter_declaration", "variadic_parameter_declaration"):
            continue
        ty = p.child_by_field_name("type")
        tname = re.sub(r"^[*\[\]]+", "", _t(ty, self.src)).split(".")[-1] if ty is not None else ""
        names = [c for c in p.children if c.type == "identifier"]
        for nm in names:
            pn = _t(nm, self.src)
            params.append(pn)
            ptypes[pn] = tname
        if not names:
            params.append(f"_{len(params)}")
    return params, ptypes


def _go_recv_type(self, node: Node) -> str:
    rcv = node.child_by_field_name("receiver")
    for p in _named(rcv):
        ty = p.child_by_field_name("type")
        if ty is not None:
            return re.sub(r"^[*]+", "", _t(ty, self.src)).split("[")[0].split(".")[-1]
    return ""


def _go_class(self, name: str) -> dict:
    for c in self.classes:
        if c["name"] == name:
            return c
    c = {"name": name, "repo": self.repo, "file": self.rel, "line": 1, "kind": "class", "bases": [], "fields": {},
         "field_annos": {}, "annotations": [], "methods": []}
    self.classes.append(c)
    return c


_GO_ROUTE_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "Any", "Handle", "HandleFunc",
                   "Get", "Post", "Put", "Delete", "Patch", "Head", "Options", "Match", "Add"}
_GO_ROUTER_RECV = re.compile(r"(?i)^(r|e|g|app|api|v\d+|router|mux|m|srv|server|group|grp|admin|auth\w*|private|public|"
                             r"protected|routes?|engine|http|\w*(router|group|api|routes|mux|grp))$")


def _go_func(self, node: Node, name: str, params, ptypes, kind: str, recv_var: str = ""):
    fn = self.new_function(name, node, params, kind=kind, param_types=ptypes)
    if recv_var:
        fn["recv_var"] = recv_var                    # 메서드 리시버: h.db → this.db
    body = node.child_by_field_name("body")
    fn["has_body"] = body is not None
    if body is not None:
        self._fn_stack.append(fn)
        self.visit_children(body, self.visit_go)
        self._fn_stack.pop()
    return fn


_GO_STD_PKGS = {"fmt", "http", "os", "io", "ioutil", "filepath", "path", "strings", "strconv", "bytes", "errors", "time", "log",
                 "json", "xml", "sql", "context", "sync", "url", "template", "html", "exec", "rand", "md5", "sha1", "sha256",
                 "hex", "base64", "regexp", "sort", "math", "bufio", "gin", "echo", "mux", "chi", "fiber", "zap", "logrus",
                 "uuid", "jwt", "bcrypt", "gorm", "sqlx", "redis", "mongo", "bson", "atomic", "unicode", "utf8", "reflect"}


def _go_prepass(self, root: Node):
    """import 한 패키지 이름과 파일 최상위 리터럴 상수/변수 (값 추적에서 데이터로 보지 않음)"""
    pkgs, consts = set(_GO_STD_PKGS), {}
    for n in _walk(root):
        if n.type == "import_spec":
            nm = n.child_by_field_name("name")
            pth = n.child_by_field_name("path")
            p = (_lit(self, pth) or "") if pth is not None else ""
            pkgs.add(_t(nm, self.src) if nm is not None and _t(nm, self.src) not in ("_", ".") else p.split("/")[-1].split(".")[0])
        elif n.type in ("const_spec", "var_spec") and _go_toplevel(n):
            val = n.child_by_field_name("value")
            vs = _named(val)
            names = [c for c in n.children if c.type == "identifier"]
            for i, nm in enumerate(names):
                v = vs[i] if i < len(vs) else (vs[0] if len(vs) == 1 else None)
                if n.type == "const_spec" or (v is not None and _go_literalish(self, v)):
                    consts[_t(nm, self.src)] = True
    self._go_pkgs, self._go_consts = pkgs, consts


def _go_toplevel(n: Node) -> bool:
    p = n.parent
    while p is not None:
        if p.type in ("function_declaration", "method_declaration", "func_literal"):
            return False
        p = p.parent
    return True


def _go_literalish(self, v: Node) -> bool:
    """리터럴/리터럴만으로 된 복합값([]byte("x"), map[string]bool{"a": true})"""
    for d in _walk(v):
        if d.type in ("identifier",) and _t(d, self.src) not in ("true", "false", "nil", "iota"):
            return False
        if d.type == "call_expression" and not re.match(r"^\[\]byte\(|^string\(", _t(d, self.src)):
            return False
    return True


def visit_go(self: FileExtractor, node: Node):
    ty = node.type
    groups = self.__dict__.setdefault("_go_groups", {})
    if ty == "source_file" and not hasattr(self, "_go_pkgs"):
        _go_prepass(self, node)
    if ty == "type_declaration":
        for spec in _named(node):
            if spec.type != "type_spec":
                continue
            nm = spec.child_by_field_name("name")
            st = spec.child_by_field_name("type")
            if nm is None:
                continue
            c = _go_class(self, _t(nm, self.src))
            c["line"] = spec.start_point[0] + 1
            c["kind"] = "interface" if st is not None and st.type == "interface_type" else "class"
            if st is not None and st.type == "struct_type":
                for fd in _walk(st):
                    if fd.type == "field_declaration":
                        ft = fd.child_by_field_name("type")
                        tname = re.sub(r"^[*\[\]]+", "", _t(ft, self.src)).split(".")[-1] if ft is not None else ""
                        names = [c2 for c2 in fd.children if c2.type == "field_identifier"]
                        for f in names:
                            c["fields"][_t(f, self.src)] = tname
                        if not names and tname:           # 임베딩 → 상속처럼
                            c["bases"].append(tname)
        return
    if ty == "function_declaration":
        nm = node.child_by_field_name("name")
        params, ptypes = _go_params(self, node.child_by_field_name("parameters"))
        _go_func(self, node, _t(nm, self.src), params, ptypes, "function")
        return
    if ty == "method_declaration":
        nm = node.child_by_field_name("name")
        rt = _go_recv_type(self, node)
        params, ptypes = _go_params(self, node.child_by_field_name("parameters"))
        cls = _go_class(self, rt) if rt else None
        if cls is not None:
            self._cls_stack.append(cls)
        rv = ""
        for p in _named(node.child_by_field_name("receiver")):
            idn = next((c for c in p.children if c.type == "identifier"), None)
            if idn is not None:
                rv = _t(idn, self.src)
        _go_func(self, node, _t(nm, self.src), params, ptypes, "method" if cls else "function", recv_var=rv)
        if cls is not None:
            self._cls_stack.pop()
        return
    if ty == "func_literal":
        if self.cid(node) in self.__dict__.get("_go_done_lits", set()):
            return                                   # 라우트 핸들러로 이미 처리
        params, ptypes = _go_params(self, node.child_by_field_name("parameters"))
        fn = _go_func(self, node, "<anon>", params, ptypes, "anon")
        self._go_last_anon = fn["id"]
        return
    if ty == "short_var_declaration" or ty == "assignment_statement":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        ls, rs = _named(left), _named(right)
        for i, lv in enumerate(ls):
            val = rs[i] if i < len(rs) else (rs[0] if len(rs) == 1 else None)
            self.add_assign(_go_target(self, lv), val, node.start_point[0] + 1)
        # 라우터 그룹: api := r.Group("/api", mw...)
        if len(ls) == 1 and len(rs) == 1 and rs[0].type == "call_expression":
            _go_group_decl(self, _t(ls[0], self.src), rs[0], groups)
        self.visit_children(node, self.visit_go)
        return
    if ty == "var_spec":
        names = [c for c in node.children if c.type == "identifier"]
        val = node.child_by_field_name("value")
        vs = _named(val)
        vt = node.child_by_field_name("type")
        for i, nmn in enumerate(names):
            v = vs[i] if i < len(vs) else (vs[0] if len(vs) == 1 else None)
            if self._fn_stack and self._fn_stack[-1].get("kind") != "file":
                self.add_assign(_t(nmn, self.src), v, node.start_point[0] + 1,
                                self.clean_type(_t(vt, self.src)) if vt is not None else "")
            elif v is not None and v.type in ("interpreted_string_literal", "raw_string_literal") and self.classes is not None:
                self.__dict__.setdefault("_go_consts", {})[_t(nmn, self.src)] = _lit(self, v)
        self.visit_children(node, self.visit_go)
        return
    if ty == "call_expression":
        name, recv, args = _go_call_parts(self, node)
        if name:
            ctor = False
            self.add_call(node, name, _t(recv, self.src) if recv is not None else "", args,
                          kind="new" if ctor else "call")
            _go_route(self, node, name, recv, args, groups)
            # 포인터로 채우는 바인딩: c.ShouldBindJSON(&req) / json.Unmarshal(body, &req) / dec.Decode(&req) → req 에 그 값을 대입
            if re.match(r"^(ShouldBind\w*|Bind\w*|MustBind\w*|BodyParser|QueryParser|ParamsParser|Decode|Unmarshal|"
                        r"UnmarshalJSON|Scan|Parse\w*Into)$", name) and args:
                tgt = next((a for a in reversed(args) if a.type == "unary_expression" and _t(a, self.src).startswith("&")), None)
                if tgt is not None:
                    var = _t(tgt, self.src).lstrip("&").strip()
                    if re.match(r"^[A-Za-z_]\w*(\.\w+)*$", var):
                        src_node = node if name not in ("Unmarshal",) else args[0]
                        self.add_assign(var, src_node, node.start_point[0] + 1)
    self.visit_children(node, self.visit_go)


def _go_target(self, n: Node) -> str:
    t = _t(n, self.src).strip()
    fn = self._fn_stack[-1] if self._fn_stack else {}
    rv = fn.get("recv_var")
    if rv and t.startswith(rv + "."):
        return "this." + t[len(rv) + 1:]
    return t


def _go_call_parts(self, n: Node):
    fnode = n.child_by_field_name("function")
    args = _named(n.child_by_field_name("arguments"))
    if fnode is None:
        return "", None, args
    if fnode.type == "selector_expression":
        fld = fnode.child_by_field_name("field")
        return _t(fld, self.src), fnode.child_by_field_name("operand"), args
    if fnode.type in ("identifier", "field_identifier"):
        return _t(fnode, self.src), None, args
    if fnode.type == "generic_type" or fnode.type == "index_expression":
        return _t(fnode, self.src).split("[")[0].split(".")[-1], None, args
    if fnode.type == "parenthesized_expression":       # []byte(x) 형 변환은 type_conversion 이므로 여기 안 옴
        return "", None, args
    return _t(fnode, self.src).split(".")[-1][:60], None, args


def _go_group_decl(self, var: str, call: Node, groups: dict):
    name, recv, args = _go_call_parts(self, call)
    if name not in ("Group", "Route", "PathPrefix", "Subrouter", "Party"):
        return
    base = groups.get(_t(recv, self.src), ("", [])) if recv is not None else ("", [])
    p = _lit(self, args[0]) if args else ""
    mws = [_go_mw_name(self, a) for a in args[1:]]
    if name == "Subrouter" and recv is not None and recv.type == "call_expression":   # r.PathPrefix("/api").Subrouter()
        n2, r2, a2 = _go_call_parts(self, recv)
        if n2 == "PathPrefix" and a2:
            base0 = groups.get(_t(r2, self.src), ("", [])) if r2 is not None else ("", [])
            groups[var] = (base0[0] + (_lit(self, a2[0]) or ""), list(base0[1]))
            return
    groups[var] = (base[0] + (p or ""), list(base[1]) + [m for m in mws if m])


def _go_mw_name(self, a: Node) -> str:
    t = _t(a, self.src).strip()
    parts = re.sub(r"\(.*$", "", t, flags=re.S).split(".")
    if len(parts) >= 2 and re.match(r"^(New|Handler|Middleware|WithConfig|Config|Default|Func|Wrap)$", parts[-1]):
        return ".".join(parts[-2:])[:60]           # basicauth.New / jwtware.New → 패키지 이름이 의미를 가짐
    return parts[-1][:60]


def _go_route(self, node: Node, name: str, recv: Node | None, args: list[Node], groups: dict):
    rt = _t(recv, self.src) if recv is not None else ""
    if name == "Use" and recv is not None and args and _lit(self, args[0]) is not None and len(args) >= 2:
        # Fiber app.Use("/api", jwtware.New(...)) — 경로 prefix 미들웨어
        self._mount(kind="prefix_mw", prefix=_lit(self, args[0]), middlewares=[_go_mw_name(self, a) for a in args[1:]],
                    line=node.start_point[0] + 1, recv=rt)
        return
    if name == "Use" and recv is not None and rt in groups:
        g = groups[rt]
        groups[rt] = (g[0], g[1] + [_go_mw_name(self, a) for a in args])
        return
    if name == "Use" and recv is not None and _GO_ROUTER_RECV.match(rt):
        groups.setdefault(rt, ("", []))
        g = groups[rt]
        groups[rt] = (g[0], g[1] + [_go_mw_name(self, a) for a in args])
        return
    if name not in _GO_ROUTE_VERBS or len(args) < 2:
        return
    if not (rt in groups or _GO_ROUTER_RECV.match(rt) or rt in ("http", "mux")):
        return
    path = _lit(self, args[0])
    if path is None or not path.startswith("/") and path != "":
        if not (path or "").startswith("/"):
            return
    meth = name.upper() if name.upper() in _HTTP_VERBS else "ANY"
    # mux.HandleFunc("/x", h).Methods("POST")
    par = node.parent
    if par is not None and par.type == "selector_expression" and par.parent is not None and par.parent.type == "call_expression":
        n2, _r2, a2 = _go_call_parts(self, par.parent)
        if n2 == "Methods" and a2:
            meth = (_lit(self, a2[0]) or meth).upper()
    prefix, mws = groups.get(rt, ("", []))
    full = re.sub(r":(\w+)", r"{\1}", (prefix or "") + path)
    full = re.sub(r"\*(\w+)", r"{\1}", full)
    if b"labstack/echo" in self.src and len(args) >= 3:
        handler = args[1]                       # Echo: e.GET(path, handler, middleware...)
        mws = list(mws) + [_go_mw_name(self, a) for a in args[2:]]
    else:
        handler = args[-1]
        mws = list(mws) + [_go_mw_name(self, a) for a in args[1:-1]]
    # 미들웨어로 감싼 핸들러: AuthMiddleware(http.HandlerFunc(h)) / auth(h)
    while handler.type == "call_expression":
        hn, _hr, ha = _go_call_parts(self, handler)
        if not ha:
            break
        if hn not in ("HandlerFunc",):
            mws.append(hn)
        handler = ha[-1]
    route = {"framework": "go", "method": meth, "path": full or "/", "file": self.rel, "line": node.start_point[0] + 1,
             "code": self.code_line(node.start_point[0] + 1), "repo": self.repo, "middlewares": [m for m in mws if m][:8]}
    if handler.type == "func_literal":
        lid = getattr(self, "_go_pending_route_anon", None)
        # func_literal 은 visit_children 에서 아직 방문 전 → 먼저 함수로 만든다
        params, ptypes = _go_params(self, handler.child_by_field_name("parameters"))
        fn = _go_func(self, handler, f"route_{meth}_{full}", params, ptypes, "anon")
        self.__dict__.setdefault("_go_done_lits", set()).add(self.cid(handler))
        route["handler_id"] = fn["id"]
        del lid
    elif handler.type == "selector_expression":
        route["handler_ref"] = _t(handler.child_by_field_name("field"), self.src)
        route["handler_qual"] = _t(handler.child_by_field_name("operand"), self.src)
    else:
        route["handler_ref"] = _t(handler, self.src).split(".")[-1]
    self.routes.append(route)


# =========================================================================== C#
def _cs_attrs(self, node: Node) -> list[dict]:
    out = []
    for al in node.children:
        if al.type != "attribute_list":
            continue
        for a in _named(al):
            if a.type != "attribute":
                continue
            nm = a.child_by_field_name("name")
            name = _t(nm, self.src).split(".")[-1] if nm is not None else ""
            name = re.sub(r"Attribute$", "", name)
            args, kv = [], {}
            aal = _first(a, ("attribute_argument_list",))
            for arg in _named(aal):
                if arg.type != "attribute_argument":
                    continue
                txt = _t(arg, self.src)
                m = re.match(r"^\s*(\w+)\s*[=:]\s*(.+)$", txt, re.S)
                if m:
                    kv[m.group(1)] = _strip_quotes(m.group(2).strip())
                else:
                    args.append(_strip_quotes(txt.strip()))
            out.append({"name": name, "args": args, "kv": kv, "line": a.start_point[0] + 1})
    return out


def _cs_params(self, plist: Node | None):
    params, ptypes, pannos = [], {}, []
    for p in _named(plist):
        if p.type != "parameter":
            continue
        nm = p.child_by_field_name("name")
        ty = p.child_by_field_name("type")
        pn = _t(nm, self.src) if nm is not None else f"_{len(params)}"
        params.append(pn)
        ptypes[pn] = self.clean_type(_t(ty, self.src)) if ty is not None else ""
        if ty is not None and not ptypes[pn]:
            ptypes[pn] = _t(ty, self.src).strip()
        pannos.append([a["name"] for a in _cs_attrs(self, p)])
    return params, ptypes, pannos


_CS_FN = {"method_declaration", "constructor_declaration", "local_function_statement", "operator_declaration"}


def visit_csharp(self: FileExtractor, node: Node):
    ty = node.type
    if ty in ("class_declaration", "interface_declaration", "record_declaration", "struct_declaration"):
        nm = node.child_by_field_name("name")
        bases = []
        bl = _first(node, ("base_list",))
        for b in _named(bl):
            bases.append(_t(b, self.src).split("<")[0].split(".")[-1])
        cls = {"name": _t(nm, self.src), "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
               "kind": "interface" if ty == "interface_declaration" else "class", "bases": bases, "fields": {},
               "field_annos": {}, "annotations": _cs_attrs(self, node), "methods": []}
        self.classes.append(cls)
        self._cls_stack.append(cls)
        body = node.child_by_field_name("body")
        if body is not None:
            self.visit_children(body, self.visit_csharp)
        self._cls_stack.pop()
        _cs_controller_routes(self, cls)
        return
    if ty in ("field_declaration", "property_declaration") and self._cls_stack and \
            (not self._fn_stack or self._fn_stack[-1].get("kind") == "file"):
        cls = self._cls_stack[-1]
        annos = _cs_attrs(self, node)
        if ty == "property_declaration":
            nm = node.child_by_field_name("name")
            tyn = node.child_by_field_name("type")
            if nm is not None:
                cls["fields"][_t(nm, self.src)] = self.clean_type(_t(tyn, self.src)) if tyn is not None else ""
                if annos:
                    cls["field_annos"][_t(nm, self.src)] = annos
        else:
            vd = _first(node, ("variable_declaration",))
            tyn = vd.child_by_field_name("type") if vd is not None else None
            for d in _named(vd):
                if d.type == "variable_declarator":
                    nm = d.child_by_field_name("name")
                    if nm is not None:
                        cls["fields"][_t(nm, self.src)] = self.clean_type(_t(tyn, self.src)) if tyn is not None else ""
                        if annos:
                            cls["field_annos"][_t(nm, self.src)] = annos
                        val = next((c for c in _named(d) if nm is None or c.start_byte != nm.start_byte), None)
                        if val is not None and val.type in ("string_literal", "verbatim_string_literal"):
                            cls.setdefault("consts", {})[_t(nm, self.src)] = _t(val, self.src)[:300]
        return
    if ty in _CS_FN:
        nm = node.child_by_field_name("name")
        name = _t(nm, self.src) if nm is not None else "<ctor>"
        if ty == "constructor_declaration":
            name = "<init>"
        params, ptypes, pannos = _cs_params(self, node.child_by_field_name("parameters"))
        fn = self.new_function(name, node, params, kind="method" if self._cls_stack else "function",
                               annotations=_cs_attrs(self, node), param_types=ptypes, param_annos=pannos)
        rt = node.child_by_field_name("returns") or node.child_by_field_name("type")
        if rt is not None:
            fn["ret"] = self.clean_type(_t(rt, self.src))
        body = node.child_by_field_name("body")
        fn["has_body"] = body is not None
        if body is not None:
            self._fn_stack.append(fn)
            if body.type == "arrow_expression_clause":
                ex = next(iter(_named(body)), None)
                if ex is not None:
                    self.add_assign("<return>", ex, ex.start_point[0] + 1)
            self.visit_children(body, self.visit_csharp)
            self._fn_stack.pop()
        return
    if ty in ("lambda_expression", "anonymous_method_expression"):
        if self.cid(node) in self.__dict__.get("_cs_done", set()):
            return
        plist = node.child_by_field_name("parameters")
        params, ptypes, pannos = _cs_params(self, plist) if plist is not None and plist.type == "parameter_list" else \
            ([_t(plist, self.src)] if plist is not None else [], {}, [])
        fn = self.new_function("<anon>", node, params, kind="anon", param_types=ptypes, param_annos=pannos)
        body = node.child_by_field_name("body")
        if body is not None:
            self._fn_stack.append(fn)
            if body.type != "block":
                self.add_assign("<return>", body, body.start_point[0] + 1)
            self.visit_children(body, self.visit_csharp)
            self._fn_stack.pop()
        return
    if ty == "variable_declarator":
        nm = node.child_by_field_name("name")
        val = next((c for c in _named(node) if (nm is None or c.start_byte != nm.start_byte) and c.type not in ("bracketed_argument_list",)), None)
        if nm is not None:
            vd = node.parent
            tyn = vd.child_by_field_name("type") if vd is not None and vd.type == "variable_declaration" else None
            self.add_assign(_t(nm, self.src), val, node.start_point[0] + 1,
                            self.clean_type(_t(tyn, self.src)) if tyn is not None and tyn.type != "implicit_type" else "")
        self.visit_children(node, self.visit_csharp)
        return
    if ty == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None:
            tgt = _t(left, self.src).strip()
            if tgt.startswith("this."):
                tgt = "this." + tgt[5:]
            self.add_assign(tgt, right, node.start_point[0] + 1)
            m = re.match(r"^(.*)\.(\w+)$", tgt)
            if m and m.group(2) in ("CommandText", "FileName", "Arguments", "InnerHtml", "XmlResolver", "DtdProcessing",
                                    "TypeNameHandling", "Location"):
                self.add_call(node, "=" + m.group(2), m.group(1), [right], kind="assign")
        self.visit_children(node, self.visit_csharp)
        return
    if ty == "invocation_expression":
        name, recv, args, names = _cs_call_parts(self, node)
        if name:
            self.add_call(node, name, _t(recv, self.src) if recv is not None else "", args, arg_names=names)
            _cs_minimal_route(self, node, name, recv, args)
    elif ty == "object_creation_expression":
        tyn = node.child_by_field_name("type")
        args, names = _cs_args(self, node.child_by_field_name("arguments"))
        init = node.child_by_field_name("initializer") or _first(node, ("initializer_expression",))
        if init is not None:
            # 개체 이니셜라이저: new ProcessStartInfo { FileName = "/bin/bash", Arguments = $"-c \"{x}\"" } → 이름 있는 인자로
            for asg in _named(init):
                if asg.type == "assignment_expression":
                    lft, rgt = asg.child_by_field_name("left"), asg.child_by_field_name("right")
                    if lft is not None and rgt is not None:
                        args.append(rgt)
                        names.append(_t(lft, self.src).strip())
        if tyn is not None:
            call = self.add_call(node, _t(tyn, self.src).split("<")[0].split(".")[-1], "new", args, kind="new", arg_names=names)
            if call is not None and init is not None:
                # 보고 위치: 위험한 속성이 설정된 줄 (Arguments = $"-c \"{x}\"" / CommandText = "..." + x)
                for a, nm in zip(args, names):
                    if nm in ("Arguments", "CommandText", "FileName", "Url", "RequestUri", "Command", "Query", "Path") and \
                            a.start_point[0] > node.start_point[0] and not _lit(self, a):
                        call["line"] = a.start_point[0] + 1
                        call["code"] = self.code_line(call["line"])
                        break
    self.visit_children(node, self.visit_csharp)


def _cs_args(self, al: Node | None):
    args, names = [], []
    for a in _named(al):
        if a.type != "argument":
            continue
        nm = a.child_by_field_name("name")
        ex = [c for c in _named(a) if (nm is None or c.start_byte != nm.start_byte) and c.type != "name_colon"]
        if ex:
            args.append(ex[-1])
            nc = _first(a, ("name_colon",))
            names.append(_t(nc, self.src).rstrip(": ") if nc is not None else None)
    return args, names


def _cs_call_parts(self, n: Node):
    fnode = n.child_by_field_name("function")
    args, names = _cs_args(self, n.child_by_field_name("arguments"))
    if fnode is None:
        return "", None, args, names
    if fnode.type in ("member_access_expression", "conditional_access_expression"):
        nm = fnode.child_by_field_name("name")
        return _t(nm, self.src).split("<")[0], fnode.child_by_field_name("expression"), args, names
    if fnode.type in ("identifier", "generic_name"):
        return _t(fnode, self.src).split("<")[0], None, args, names
    return _t(fnode, self.src).split("(")[0].split(".")[-1].split("<")[0][:60], None, args, names


_CS_VERB_ATTR = {"HttpGet": "GET", "HttpPost": "POST", "HttpPut": "PUT", "HttpDelete": "DELETE", "HttpPatch": "PATCH",
                 "HttpHead": "HEAD", "HttpOptions": "OPTIONS", "Route": "ANY", "AcceptVerbs": "ANY"}
_CS_AUTH_ATTR = {"Authorize", "AllowAnonymous"}


def _cs_controller_routes(self, cls: dict):
    """[Route("api/[controller]")] + [HttpGet("{id}")] → 라우트. 클래스의 [Authorize]/[AllowAnonymous] 는 메서드로 상속."""
    is_ctl = cls["name"].endswith("Controller") or any(b in ("Controller", "ControllerBase", "ApiController") for b in cls["bases"]) \
        or any(a["name"] in ("ApiController", "Controller") for a in cls["annotations"])
    if not is_ctl:
        return
    ctl = re.sub(r"Controller$", "", cls["name"])
    croutes = [a for a in cls["annotations"] if a["name"] == "Route"]
    cprefix = (croutes[0]["args"][0] if croutes and croutes[0]["args"] else "")
    cprefix = cprefix.replace("[controller]", ctl.lower()).replace("[area]", "")
    cls_auth = [a for a in cls["annotations"] if a["name"] in _CS_AUTH_ATTR]
    for f in self.functions:
        if f["id"] not in cls["methods"] or f["name"] in ("<init>",):
            continue
        verbs = [a for a in f["annotations"] if a["name"] in _CS_VERB_ATTR]
        if not verbs and not croutes:
            continue
        if any(a["name"] == "NonAction" for a in f["annotations"]):
            continue
        # 메서드에 Authorize/AllowAnonymous 가 없으면 클래스 것을 물려받는다 (AllowAnonymous 가 우선)
        own = {a["name"] for a in f["annotations"]}
        f["annotations"] = list(f["annotations"]) + [dict(a, inherited=True) for a in cls_auth if a["name"] not in own]
        for v in (verbs or [{"name": "Route", "args": [""], "kv": {}}]):
            tmpl = (v["args"][0] if v["args"] else v["kv"].get("template", "")) or ""
            tmpl = tmpl.replace("[action]", f["name"].lower()).replace("[controller]", ctl.lower())
            path = tmpl if tmpl.startswith("/") or tmpl.startswith("~/") else "/" + "/".join(x.strip("/") for x in (cprefix, tmpl) if x)
            path = re.sub(r"\{(\w+)(:[^}]*)?\??\}", r"{\1}", path.lstrip("~"))
            self.routes.append({"framework": "aspnet", "method": _CS_VERB_ATTR[v["name"]], "path": path or "/",
                                "handler_id": f["id"], "file": self.rel, "line": f["line"], "code": self.code_line(f["line"]),
                                "repo": self.repo, "middlewares": []})


def _cs_minimal_route(self, node: Node, name: str, recv: Node | None, args: list[Node]):
    m = re.match(r"^Map(Get|Post|Put|Delete|Patch|Methods)?$", name)
    if not m or len(args) < 2:
        return
    path = _lit(self, args[0])
    if path is None:
        return
    meth = (m.group(1) or "ANY").upper().replace("METHODS", "ANY")
    mws = []
    # .RequireAuthorization() / .AllowAnonymous() 체인
    par = node.parent
    while par is not None and par.type in ("member_access_expression", "invocation_expression"):
        if par.type == "invocation_expression":
            n2, _r, _a, _n = _cs_call_parts(self, par)
            if n2 in ("RequireAuthorization", "AllowAnonymous", "RequireRateLimiting", "RequireCors"):
                mws.append(n2 + ("(" + ",".join(_t(x, self.src) for x in _a) + ")" if _a else ""))
        par = par.parent
    h = args[-1]
    route = {"framework": "aspnet", "method": meth, "path": re.sub(r"\{(\w+)(:[^}]*)?\??\}", r"{\1}", path),
             "file": self.rel, "line": node.start_point[0] + 1, "code": self.code_line(node.start_point[0] + 1),
             "repo": self.repo, "middlewares": mws}
    if h.type in ("lambda_expression", "anonymous_method_expression"):
        before = {f["id"] for f in self.functions}
        visit_csharp(self, h)
        new = [f for f in self.functions if f["id"] not in before and f["kind"] == "anon"]
        if new:
            route["handler_id"] = new[0]["id"]
            self.__dict__.setdefault("_cs_done", set()).add(self.cid(h))
    else:
        route["handler_ref"] = _t(h, self.src).split(".")[-1]
    self.routes.append(route)


# =========================================================================== Ruby
def _rb_params(self, plist: Node | None):
    params = []
    for p in _named(plist):
        if p.type == "identifier":
            params.append(_t(p, self.src))
        else:
            idn = p.child_by_field_name("name") or _first(p, ("identifier",))
            if idn is not None:
                params.append(_t(idn, self.src))
    return params, {}


def _rb_const(self, n: Node | None) -> str:
    return _t(n, self.src).split("::")[-1] if n is not None else ""


_RB_FILTERS = {"before_action", "before_filter", "prepend_before_action", "append_before_action",
               "skip_before_action", "skip_before_filter", "around_action"}


def visit_ruby(self: FileExtractor, node: Node):
    ty = node.type
    if ty in ("class", "module"):
        nm = node.child_by_field_name("name")
        sup = node.child_by_field_name("superclass")
        bases = [_rb_const(self, _first(sup, ("constant", "scope_resolution")))] if sup is not None else []
        full = _t(nm, self.src)
        cls = {"name": full.split("::")[-1], "fqn": full, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
               "kind": "class" if ty == "class" else "module", "bases": [b for b in bases if b], "fields": {},
               "field_annos": {}, "annotations": [], "methods": [], "filters": []}
        prefix = "/".join(self.__dict__.get("_rb_mods", []))
        if prefix:
            cls["fqn"] = prefix + "::" + full
        self.classes.append(cls)
        self._cls_stack.append(cls)
        mods = self.__dict__.setdefault("_rb_mods", [])
        mods.append(full)
        body = node.child_by_field_name("body")
        if body is not None:
            self.visit_children(body, self.visit_ruby)
        mods.pop()
        self._cls_stack.pop()
        _rb_apply_filters(self, cls)
        return
    if ty in ("method", "singleton_method"):
        nm = node.child_by_field_name("name")
        params, ptypes = _rb_params(self, node.child_by_field_name("parameters"))
        vis = self.__dict__.get("_rb_private", set())
        fn = self.new_function(_t(nm, self.src), node, params, kind="method" if self._cls_stack else "function",
                               param_types=ptypes)
        if self._cls_stack and self._cls_stack[-1]["name"] in vis:
            fn["private"] = True
        body = node.child_by_field_name("body")
        fn["has_body"] = body is not None
        if body is not None:
            self._fn_stack.append(fn)
            last = _named(body)[-1:] if body.type == "body_statement" else []
            for ex in last:                                # 루비 암묵 반환: 마지막 식
                if ex.type not in ("return",):
                    self.add_assign("<return>", ex, ex.start_point[0] + 1)
            self.visit_children(body, self.visit_ruby)
            self._fn_stack.pop()
        return
    if ty == "identifier" and _t(node, self.src) == "private" and self._cls_stack and \
            node.parent is not None and node.parent.type in ("body_statement",):
        self.__dict__.setdefault("_rb_private", set()).add(self._cls_stack[-1]["name"])
        return
    if ty in ("block", "do_block") and self.cid(node) in self.__dict__.get("_rb_done_blocks", set()):
        return                                       # 라우트 namespace/resources/Sinatra 블록으로 이미 처리
    if ty in ("block", "do_block") and not _rb_is_routes_block(self, node):
        params, _pt = _rb_params(self, node.child_by_field_name("parameters"))
        fn = self.new_function("<anon>", node, params, kind="anon")
        self._fn_stack.append(fn)
        self.visit_children(node, self.visit_ruby)
        self._fn_stack.pop()
        return
    if ty in ("assignment", "operator_assignment"):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None:
            tgt = _t(left, self.src).strip()
            if tgt.startswith("@") and not tgt.startswith("@@"):
                tgt = "this." + tgt[1:]
            self.add_assign(tgt, right, node.start_point[0] + 1)
        self.visit_children(node, self.visit_ruby)
        return
    if ty == "return":
        ex = next(iter(_named(_first(node, ("argument_list",)) or node)), None)
        if ex is not None and self._fn_stack and self._fn_stack[-1].get("kind") != "file":
            self.add_assign("<return>", ex, node.start_point[0] + 1)
        self.visit_children(node, self.visit_ruby)
        return
    if ty == "call":
        name, recv, args, names = _rb_call_parts(self, node)
        if name:
            if name in _RB_FILTERS and self._cls_stack and (not self._fn_stack or self._fn_stack[-1].get("kind") == "file"):
                _rb_filter_decl(self, name, args, names)
            ctor = name == "new" and recv is not None and recv.type in ("constant", "scope_resolution")
            self.add_call(node, _rb_const(self, recv) if ctor else name, "new" if ctor else (_t(recv, self.src) if recv is not None else ""),
                          args, kind="new" if ctor else "call", arg_names=names)
            _rb_route(self, node, name, recv, args, names)
    elif ty in ("subshell",) and self._fn_stack:
        # `cmd #{x}` 백틱 / %x() → 명령 실행
        self.add_call(node, "`", "", [node], kind="call")
    self.visit_children(node, self.visit_ruby)


def _rb_call_parts(self, n: Node):
    meth = n.child_by_field_name("method")
    recv = n.child_by_field_name("receiver")
    al = n.child_by_field_name("arguments")
    args, names = [], []
    for a in _named(al):
        if a.type == "pair":
            k, v = a.child_by_field_name("key"), a.child_by_field_name("value")
            args.append(v if v is not None else a)
            names.append(_t(k, self.src).rstrip(":").lstrip(":") if k is not None else None)
        elif a.type in ("block_argument", "splat_argument", "hash_splat_argument"):
            args.append(a)
            names.append(None)
        else:
            args.append(a)
            names.append(None)
    blk = n.child_by_field_name("block")
    if blk is not None:
        args.append(blk)
        names.append("&block")
    return (_t(meth, self.src) if meth is not None else ""), recv, args, names


def _rb_filter_decl(self, name: str, args, names):
    cls = self._cls_stack[-1]
    only = except_ = None
    filt = []
    for a, nm in zip(args, names):
        if nm == "only":
            only = [_t(x, self.src).lstrip(":").strip("'\"") for x in (_named(a) if a.type == "array" else [a])]
        elif nm == "except":
            except_ = [_t(x, self.src).lstrip(":").strip("'\"") for x in (_named(a) if a.type == "array" else [a])]
        elif nm is None and a.type in ("simple_symbol", "symbol"):
            filt.append(_t(a, self.src).lstrip(":"))
    for f in filt:
        cls["filters"].append({"kind": "skip" if name.startswith("skip") else "add", "name": f, "only": only, "except": except_})


def _rb_apply_filters(self, cls: dict):
    """before_action :authenticate_user!, only: [...] → 메서드 어노테이션 (only/except 반영). 클래스 전체 필터는 클래스 어노테이션."""
    for flt in cls.get("filters", []):
        if flt["kind"] == "add" and not flt["only"] and not flt["except"]:
            cls["annotations"].append({"name": flt["name"], "args": [], "kv": {"filter": "before_action"}, "line": cls["line"]})
    for f in self.functions:
        if f["id"] not in cls["methods"]:
            continue
        names = []
        skipped = set()
        for flt in cls.get("filters", []):
            applies = (flt["only"] is None or f["name"] in flt["only"]) and (flt["except"] is None or f["name"] not in flt["except"])
            if not applies:
                continue
            if flt["kind"] == "skip":
                skipped.add(flt["name"])
            else:
                names.append(flt["name"])
        f["annotations"] = list(f["annotations"]) + [{"name": n, "args": [], "kv": {"filter": "before_action"}, "line": f["line"]}
                                                     for n in names if n not in skipped]
        if skipped:
            f["skipped_filters"] = sorted(skipped)


_RB_VERBS = {"get", "post", "put", "patch", "delete", "match", "root"}


def _rb_is_routes_block(self, node: Node) -> bool:
    par = node.parent
    if par is None or par.type != "call":
        return False
    nm = _t(par.child_by_field_name("method"), self.src) if par.child_by_field_name("method") is not None else ""
    if nm in ("draw", "namespace", "scope", "resources", "resource", "member", "collection", "constraints", "concern",
              "defaults", "controller"):
        return self.rel.endswith("routes.rb") or "routes" in self.rel
    return False


def _rb_route(self, node: Node, name: str, recv, args, names):
    """config/routes.rb: get 'x', to: 'ctl#act' / resources :tickets / namespace :admin do … end,
    Sinatra: get '/x' do … end"""
    in_routes = self.rel.endswith("routes.rb") or "/routes/" in "/" + self.rel
    stack = self.__dict__.setdefault("_rb_route_stack", [])
    if in_routes and name in ("namespace", "scope") and args:
        seg = _lit(self, args[0]) if args[0].type in ("simple_symbol", "string") else None
        path_kw = next((_lit(self, a) for a, nm in zip(args, names) if nm == "path"), None)
        mod_kw = next((_lit(self, a) for a, nm in zip(args, names) if nm == "module"), None)
        blk = next((a for a, nm in zip(args, names) if nm == "&block"), None)
        entry = {"path": "/" + (path_kw if path_kw is not None else (seg or "")).strip("/"),
                 "module": (seg if name == "namespace" else mod_kw) or ""}
        if blk is not None:
            stack.append(entry)
            self.visit_children(blk, self.visit_ruby)
            stack.pop()
            self.__dict__.setdefault("_rb_done_blocks", set()).add(self.cid(blk))
        return
    prefix = "".join(e["path"] for e in stack if e["path"] != "/")
    modp = "/".join(e["module"] for e in stack if e["module"])
    if in_routes and name in ("resources", "resource") and args:
        res = _lit(self, args[0]) or ""
        only = next((a for a, nm in zip(args, names) if nm == "only"), None)
        exc = next((a for a, nm in zip(args, names) if nm == "except"), None)
        ctl = next((_lit(self, a) for a, nm in zip(args, names) if nm == "controller"), None) or res
        sel = None
        arr_t = ("array", "symbol_array", "string_array")       # [:a, :b] / %i[a b] / %w[a b]
        if only is not None:
            sel = {_t(x, self.src).strip("'\"").lstrip(":") for x in (_named(only) if only.type in arr_t else [only])}
        ex = set()
        if exc is not None:
            ex = {_t(x, self.src).strip("'\"").lstrip(":") for x in (_named(exc) if exc.type in arr_t else [exc])}
        single = name == "resource"
        param = "{id}"
        acts = [("index", "GET", ""), ("create", "POST", ""), ("new", "GET", "/new"), ("show", "GET", "" if single else "/" + param),
                ("edit", "GET", ("" if single else "/" + param) + "/edit"), ("update", "PATCH", "" if single else "/" + param),
                ("update", "PUT", "" if single else "/" + param), ("destroy", "DELETE", "" if single else "/" + param)]
        if single:
            acts = [a for a in acts if a[0] != "index"]
        for act, meth, suf in acts:
            if (sel is not None and act not in sel) or act in ex:
                continue
            self.routes.append(_rb_route_dict(self, node, meth, f"{prefix}/{res}{suf}", ctl, act, modp))
        blk = next((a for a, nm in zip(args, names) if nm == "&block"), None)
        if blk is not None:
            stack.append({"path": f"/{res}/{{{re.sub(r's$', '', res)}_id}}", "module": "", "ctl": ctl,
                          "member": f"/{res}" + ("" if single else "/{id}"), "collection": f"/{res}"})
            self.visit_children(blk, self.visit_ruby)
            stack.pop()
            self.__dict__.setdefault("_rb_done_blocks", set()).add(self.cid(blk))
        return
    if in_routes and name in ("member", "collection") and stack and stack[-1].get("ctl"):
        # resources :invoices do member { get :pdf } / collection { get :export } end
        # member → /invoices/{id}/pdf, collection → /invoices/export (중첩 리소스 경로 /invoices/{invoice_id} 가 아님)
        blk = next((a for a, nm in zip(args, names) if nm == "&block"), None) if args else None
        if blk is None:
            blk = next((c for c in node.children if c.type in ("do_block", "block")), None)
        if blk is not None:
            top = stack[-1]
            saved = top["path"]
            top["path"] = top[name]
            self.visit_children(blk, self.visit_ruby)
            top["path"] = saved
            self.__dict__.setdefault("_rb_done_blocks", set()).add(self.cid(blk))
        return
    if name not in _RB_VERBS or not args:
        return
    if in_routes:
        path = _lit(self, args[0]) if name != "root" else "/"
        to = next((_lit(self, a) for a, nm in zip(args, names) if nm == "to"), None)
        if to is None and name == "root":
            to = _lit(self, args[0])
        if to is None:
            # get 'x' => 'ctl#act'
            pair = next((a for a in node.child_by_field_name("arguments").named_children if a.type == "pair"), None) \
                if node.child_by_field_name("arguments") is not None else None
            if pair is not None and _t(pair, self.src).find("=>") > 0:
                path = _lit(self, pair.child_by_field_name("key"))
                to = _lit(self, pair.child_by_field_name("value"))
        if path is None:
            return
        if not to or "#" not in to:
            seg = path.strip("/").split("/")
            rctl = stack[-1].get("ctl") if stack else None      # resources 블록 안의 get :pdf → invoices#pdf
            to = (rctl or (stack[-1]["module"] if stack and stack[-1]["module"] else "")) + "#" + (seg[-1] if seg else "")
        ctl, act = to.split("#", 1)
        verb = "ANY" if name == "match" else name.upper()
        if name == "match":
            via = next((a for a, nm in zip(args, names) if nm == "via"), None)
            if via is not None:
                verb = (_t(via, self.src).lstrip(":[").split(",")[0].strip(" :]") or "ANY").upper()
        p = path if path.startswith("/") else "/" + path
        self.routes.append(_rb_route_dict(self, node, verb, prefix + p, ctl, act, modp))
        return
    # Sinatra: get '/x' do … end (최상위 / Sinatra::Base 클래스 안)
    blk = next((a for a, nm in zip(args, names) if nm == "&block"), None)
    path = _lit(self, args[0]) if args else None
    if path is None and args and args[0].type in ("simple_symbol", "symbol") and b"Grape::API" in self.src:
        path = "/" + _t(args[0], self.src).lstrip(":")      # Grape: get :pub do … end
    if path is not None and not path.startswith("/") and b"Grape::API" in self.src:
        path = "/" + path
    if path is None and b"Grape::API" in self.src and blk is not None and (not args or names[0] == "&block"):
        path = "/"                                  # Grape: resource :ping do; get do … end; end
    if blk is not None and path is not None and path.startswith("/") and recv is None:
        before = {f["id"] for f in self.functions}
        visit_ruby(self, blk)                        # 블록만 익명 함수로 (인자는 일반 순회에서)
        new = [f for f in self.functions if f["id"] not in before and f["kind"] == "anon"]
        if new:
            self.routes.append({"framework": "grape" if b"Grape::API" in self.src else "sinatra", "method": name.upper() if name != "match" else "ANY",
                                "path": re.sub(r":(\w+)", r"{\1}", path), "handler_id": new[0]["id"], "file": self.rel,
                                "line": node.start_point[0] + 1, "code": self.code_line(node.start_point[0] + 1),
                                "repo": self.repo, "middlewares": []})
            self.__dict__.setdefault("_rb_done_blocks", set()).add(self.cid(blk))


def _rb_route_dict(self, node, meth, path, ctl, act, modp):
    ctl = ctl.strip("/")
    if modp and "/" not in ctl:
        ctl = modp + "/" + ctl
    cls = "".join(p[:1].upper() + p[1:] for p in re.split(r"[_]", ctl.split("/")[-1])) + "Controller"
    path = re.sub(r":(\w+)", r"{\1}", re.sub(r"\(\.:format\)|\(.*?\)", "", path))
    return {"framework": "rails", "method": meth, "path": re.sub(r"/+", "/", path), "handler_cls": cls, "handler_ref": act,
            "file": self.rel, "line": node.start_point[0] + 1, "code": self.code_line(node.start_point[0] + 1),
            "repo": self.repo, "middlewares": []}


# =========================================================================== 공통: 호출 이름 / 표현식
def _call_name_more(self: FileExtractor, n: Node):
    fam = self.family
    if fam == "go" and n.type == "call_expression":
        name, recv, args = _go_call_parts(self, n)
        if recv is not None and recv.type == "identifier" and _t(recv, self.src) in getattr(self, "_go_pkgs", set()) and \
                not (self._fn_stack and _t(recv, self.src) in self._fn_stack[-1].get("assigns", {})):
            # filepath.Base(x): 패키지 이름은 데이터가 아님 → 이름만 수신자로 쓰고 값 추적은 하지 않는다
            return name, [(recv, "pkg")] + [(a, "args") for a in args]
        return name, ([(recv, "recv")] if recv is not None else []) + [(a, "args") for a in args]
    if fam == "csharp":
        if n.type == "invocation_expression":
            name, recv, args, _nm = _cs_call_parts(self, n)
            return name, ([(recv, "recv")] if recv is not None else []) + [(a, "args") for a in args]
        if n.type == "object_creation_expression":
            tyn = n.child_by_field_name("type")
            args, _nm = _cs_args(self, n.child_by_field_name("arguments"))
            return (_t(tyn, self.src).split("<")[0].split(".")[-1] if tyn is not None else ""), [(a, "args") for a in args]
        if n.type == "cast_expression":
            t = _t(n.child_by_field_name("type"), self.src).strip().lower()
            if t in self._NUM_CAST or t in ("int", "long", "guid", "decimal"):
                return "cast:" + t, [(n.child_by_field_name("value"), "args")]
    if fam == "ruby" and n.type == "call":
        name, recv, args, _nm = _rb_call_parts(self, n)
        if name in ("to_i", "to_f", "to_r", "to_c", "to_sym"):
            return "cast:int", [(recv, "args")]
        return name, ([(recv, "recv")] if recv is not None else []) + [(a, "args") for a in args if a.type not in ("do_block", "block")]
    if fam == "go" and n.type == "type_conversion_expression":
        t = _t(n.child_by_field_name("type"), self.src)
        if t in ("int", "int64", "int32", "uint", "uint64", "float64", "bool"):
            return "cast:int", [(n.child_by_field_name("operand"), "args")]
    return "", []


def _expr_more(self: FileExtractor, n: Node, add, owner, stack) -> bool:
    """analyze_expr 의 언어별 처리. 처리했으면 True."""
    fam, ty = self.family, n.type
    if fam == "go":
        if ty == "identifier" and _t(n, self.src) in getattr(self, "_go_consts", {}) and \
                not (self._fn_stack and _t(n, self.src) in self._fn_stack[-1].get("assigns", {})):
            return True                               # 패키지 수준 상수 (const pasteDir = "...")
        if ty == "selector_expression":
            op, fld = n.child_by_field_name("operand"), n.child_by_field_name("field")
            rv = (self._fn_stack[-1].get("recv_var") if self._fn_stack else None)
            if op is not None and op.type == "identifier" and _t(op, self.src) in getattr(self, "_go_pkgs", set()) and \
                    not (self._fn_stack and (_t(op, self.src) in self._fn_stack[-1].get("assigns", {}) or
                                             _t(op, self.src) in self._fn_stack[-1].get("params", []))):
                return True                           # http.StatusOK / filepath.Separator: 패키지 멤버
            if op is not None and fld is not None and op.type == "identifier":
                if rv and _t(op, self.src) == rv:
                    add("this." + _t(fld, self.src), owner)
                else:
                    add(_t(op, self.src) + "." + _t(fld, self.src), owner)
                return True
            if op is not None:
                stack.append((op, owner))
            return True
        if ty in ("field_identifier", "type_identifier", "package_identifier", "qualified_type", "pointer_type",
                  "slice_type", "map_type", "array_type"):
            return True
    if fam == "csharp":
        if ty == "member_access_expression":
            ex, nm = n.child_by_field_name("expression"), n.child_by_field_name("name")
            if ex is not None and ex.type == "this_expression" and nm is not None:
                add("this." + _t(nm, self.src), owner)
                return True
            if ex is not None and ex.type == "identifier" and nm is not None:
                en = _t(ex, self.src)
                fn = self._fn_stack[-1] if self._fn_stack else {}
                if en[:1].isupper() and en not in fn.get("assigns", {}) and en not in fn.get("params", []):
                    return True                       # 타입/정적 멤버: HttpStatusCode.OK, Path.DirectorySeparatorChar
                add(en + "." + _t(nm, self.src), owner)
                return True
            if ex is not None:
                stack.append((ex, owner))
            return True
        if ty in ("predefined_type", "generic_name", "qualified_name", "type_argument_list", "nullable_type", "array_type",
                  "name_colon", "implicit_type"):
            return True
        if ty == "identifier" and n.parent is not None and n.parent.type in ("object_creation_expression",) and \
                n.parent.child_by_field_name("type") == n:
            return True
        if ty == "identifier" and self._cls_stack and _t(n, self.src) in (self._cls_stack[-1].get("consts") or {}):
            return True                               # 클래스 상수 필드 (const string BaseDir = "...")
    if fam == "ruby":
        if ty == "instance_variable":
            add("this." + _t(n, self.src).lstrip("@"), owner)
            return True
        if ty in ("constant", "scope_resolution", "simple_symbol", "hash_key_symbol"):
            return True
    return False


_GO_SRC = (r"\b(r|req|request|httpReq)\.(URL\.Query\(\)|URL\.RawQuery|URL\.Path|URL\.String\(\)|Form|PostForm|MultipartForm|"
           r"Body|Header|Cookie|Cookies|FormValue|PostFormValue|FormFile|Referer|UserAgent|Host|RequestURI|PathValue)(?!\w)|"
           r"\bmux\.Vars\(|\bchi\.URLParam\(|\bhttprouter\.Params|\bps\.ByName\(|"
           r"\b(c|ctx|context)\.(Query|DefaultQuery|Param|PostForm|DefaultPostForm|GetHeader|Cookie|FormFile|ShouldBind\w*|"
           r"Bind\w*|QueryParam|QueryParams|FormValue|FormParams|Params|Body|BodyParser|GetRawData|QueryArray|PostFormArray|"
           r"Request\(\)\.(Body|URL|Header|Form)|Cookies|Get|AllParams|Queries)\b")
_CS_SRC = (r"\b(Request|HttpContext\.Request|context\.Request|req)\.(Query|Form|Headers|Cookies|Body|Path|QueryString|"
           r"RouteValues|Params|ServerVariables|Files|ReadFormAsync|ReadFromJsonAsync)\b|\bRequest\[")
_RB_SRC = (r"\bparams\b|\brequest\.(body|raw_post|query_string|headers|params|path|url|fullpath|referer|referrer|"
           r"query_parameters|request_parameters|env|POST|GET)\b|\bcookies\[")


def register():
    from . import extract as E
    import tree_sitter_c_sharp
    import tree_sitter_go
    import tree_sitter_ruby
    from tree_sitter import Language
    E._LANGS["go"] = Language(tree_sitter_go.language())
    E._LANGS["csharp"] = Language(tree_sitter_c_sharp.language())
    E._LANGS["ruby"] = Language(tree_sitter_ruby.language())
    E.EXT_TO_LANG.update({".go": "go", ".cs": "csharp", ".rb": "ruby"})
    E.SOURCE_PATTERNS["go"] = re.compile(_GO_SRC)
    E.SOURCE_PATTERNS["csharp"] = re.compile(_CS_SRC)
    E.SOURCE_PATTERNS["ruby"] = re.compile(_RB_SRC)
    FileExtractor.visit_go = visit_go
    FileExtractor.visit_csharp = visit_csharp
    FileExtractor.visit_ruby = visit_ruby
    FileExtractor._call_name_more = _call_name_more
    FileExtractor._expr_more = _expr_more
    FileExtractor._CALL_TYPES = FileExtractor._CALL_TYPES | {"invocation_expression", "call"}
