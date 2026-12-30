"""Go(.go: net/http, gin, echo, chi, fiber) / C#(.cs: ASP.NET Core MVC·Minimal API) / Ruby(.rb: Rails, Sinatra) 추출기.

FileExtractor 에 visit_go / visit_csharp / visit_ruby 를 붙인다. 결과 형식(함수/호출/대입/클래스/어노테이션/라우트)은
다른 언어와 같아서 이후 단계(그래프, 경로 추적, 진입점, 인증 판정)를 그대로 쓴다.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from . import checks, each, typed
from .extract import FileExtractor, _strip_quotes, _t
from .csroutes import CsRouters
from .golang import type_name
from .goroutes import GoRouters
from .routers import Quiet, lit as _lit, named as _named

_HTTP_VERBS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}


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


# =========================================================================== Go
def _go_params(self, plist: Node | None):
    params, ptypes = [], {}
    quals = self._go_quals = {}                              # 인자 이름 → 타입의 패키지 별칭 (b *open.Boat 의 open)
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
            if ty is not None and (q := type_name(_t(ty, self.src))[1]):
                quals[pn] = q
        if not names:
            params.append(f"_{len(params)}")
    return params, ptypes


_GO_FILL = re.compile(r"^(ShouldBind\w*|Bind\w*|MustBind\w*|BodyParser|QueryParser|ParamsParser|Decode|Unmarshal|UnmarshalJSON|Scan|Parse\w*Into)$")
_GO_TAKES = frozenset(("bind", "decode", "unmarshal", "deserialize"))
_GO_READS = frozenset(("read", "parse", "get", "extract", "load", "receive", "populate", "fill"))
_GO_WHAT = frozenset(("body", "request", "req", "form", "payload", "params", "input", "args", "json", "xml", "query"))
_GO_OTHER = frozenset(("token", "claims", "session", "jwt", "cookie", "auth", "response", "resp", "config", "write", "send", "encode", "marshal"))


def _go_words(name: str) -> list:
    """readJSON → ["read", "json"]"""
    out, at = [], 0
    for i in range(1, len(name) + 1):
        if i == len(name) or name[i] == "_" or name[i].isupper() and (not name[i - 1].isupper() or i + 1 < len(name) and name[i + 1].islower()):
            out.append(name[at:i].strip("_").lower())
            at = i
    return [w for w in out if w]


def _go_takes(name: str) -> bool:
    """요청을 읽어 채우는 도우미의 이름인가: readJSON · decodeBody · UnmarshalBodyReusable · Parse"""
    w = _go_words(name)
    return not _GO_OTHER & set(w) and bool(_GO_TAKES & set(w) or w in (["parse"], ["read"]) or _GO_READS & set(w[:1]) and _GO_WHAT & set(w[1:]) and w != ["get", "json"])


def _go_asked(self, n: Node | None) -> bool:
    """이 식이 요청 자체인가: r · c · r.Body · c.Request · ctx.Request().Body (net/http · gin · echo · fiber · iris 의 인자)"""
    t = _t(n, self.src).lstrip("&").strip() if n is not None else ""
    root, *rest = t.split(".")
    if not root.isidentifier() or any(x.split("(")[0] not in ("Body", "Request", "Req", "Bind") for x in rest):
        return False
    for fn in reversed(self._fn_stack):
        if root in (fn.get("params") or ()):
            kind, pkg = (fn.get("param_types") or {}).get(root) or "", (fn.get("quals") or {}).get(root) or ""
            return kind == "Request" and pkg in ("http", "ghttp") or kind in ("Context", "Ctx", "RequestCtx", "RequestContext") and pkg not in ("", "context")
    return False


def _go_filled(self, name: str, recv: Node | None, args: list) -> tuple[str, Node | None]:
    """요청을 읽어 채우는 호출이면 (채워지는 변수, 요청이 적힌 자리). c.ShouldBindJSON(&req) · json.Unmarshal(body, &req) · dec.Decode(&req).
    포인터로 만든 변수는 & 없이 준다: req := new(T); c.BodyParser(req). 프로젝트가 만든 도우미도 본다: app.readJSON(w, r, &input)"""
    sure = bool(_GO_FILL.match(name)) or recv is not None and _t(recv, self.src).endswith(".Bind()")            # fiber v3: c.Bind().Body(&req)
    if not args or not sure and not _go_takes(name):
        return "", None
    at = next((i for i in range(len(args) - 1, -1, -1) if args[i].type == "unary_expression" and _t(args[i], self.src).startswith("&") or
               args[i].type == "identifier" and any(_t(args[i], self.src) in f.get("ptrs", ()) for f in self._fn_stack)), None)
    var = _t(args[at], self.src).lstrip("&").strip() if at is not None else ""
    if not var or not all(x.isidentifier() for x in var.split(".")):
        return "", None
    asked = next((a for i, a in enumerate(args) if i != at and _go_asked(self, a)), recv if recv is not None and _go_asked(self, recv) else None)
    return (var, asked) if sure or asked is not None else ("", None)


def _go_generic(self, v: Node | None) -> tuple:
    """decode[OrderReq](r) → (이름, 앞의 패키지, 인자들, 형 마디). 인자가 하나면 문법 나무에서는 형 변환과 모양이 같다"""
    if v is None:
        return "", "", [], None
    if v.type == "type_conversion_expression":
        g = v.child_by_field_name("type")
        if g is None or g.type != "generic_type":
            return "", "", [], None
        n, q = type_name(_t(g, self.src))
        return n, q, [v.child_by_field_name("operand")], next(iter(_named(g.child_by_field_name("type_arguments"))), None)
    ta = v.child_by_field_name("type_arguments") if v.type == "call_expression" else None
    if ta is None:
        return "", "", [], None
    name, recv, args = _go_call_parts(self, v)
    return name, _t(recv, self.src) if recv is not None else "", args, next(iter(_named(ta)), None)


def _go_shape(self, var: str, st: Node | None) -> str:
    """이름 없이 바로 적은 구조체 var input struct {…} → 필드를 적어 둔 기록의 이름"""
    fn = self._fn_stack[-1] if self._fn_stack else None
    if st is None or st.type != "struct_type" or not fn or fn.get("kind") == "file":
        return ""
    c = _go_class(self, f"{var}@{fn['name'].strip('<>')}{st.start_point[0] + 1}")
    c["line"], c["end_line"], c["kind"] = st.start_point[0] + 1, st.end_point[0] + 1, "class"
    _go_fields(self, c, st)
    return c["name"]


def _go_given(self, var: str, v: Node | None) -> None:
    """이름에 담기는 값이 포인터인가, 이름 없는 구조체인가, 요청을 읽어 돌려주는 도우미인가"""
    fn = self._fn_stack[-1] if self._fn_stack else None
    if v is None or not fn or fn.get("kind") == "file":
        return
    if v.type == "unary_expression" and _t(v, self.src).startswith("&") or v.type == "call_expression" and _t(v.child_by_field_name("function"), self.src) == "new":
        fn.setdefault("ptrs", []).append(var)
    lit = v.child_by_field_name("operand") if v.type == "unary_expression" else v
    if lit is not None and lit.type == "composite_literal" and (shape := _go_shape(self, var, lit.child_by_field_name("type"))):
        fn["local_types"][var] = shape
    name, _pkg, args, typ = _go_generic(self, v)
    if name and typ is not None:
        got = (fn["assigns"].get(var) or [{}])[-1]
        got["from_cid"] = self.cid(v)
        if _go_takes(name) and any(_go_asked(self, a) for a in args):
            got["fills"], got["sources"] = _t(v, self.src)[:80], got.get("sources") or [_t(v, self.src)[:80]]
            _go_local(self, var, type_name(_t(typ, self.src)))


def _go_result(self, node: Node) -> tuple[str, str]:
    """첫 번째 반환 타입 → (이름, 패키지 별칭)"""
    r = node.child_by_field_name("result")
    if r is not None and r.type == "parameter_list":
        r = next((p.child_by_field_name("type") for p in _named(r) if p.type == "parameter_declaration"), None)
    n, q = type_name(_t(r, self.src)) if r is not None else ("", "")
    return (n, q) if n.isidentifier() and n not in ("error", "bool", "string", "byte", "any") and not n.startswith(("int", "uint", "float")) else ("", "")


def _go_made(self, v: Node | None) -> tuple[str, str]:
    """만드는 식의 타입: &open.Boat{…} · Boat{} · new(Boat)"""
    if v is not None and v.type == "unary_expression":
        v = v.child_by_field_name("operand")
    if v is not None and v.type == "type_assertion_expression" and (ty := v.child_by_field_name("type")) is not None:                  # d := x.(*store.Boat)
        return type_name(_t(ty, self.src))
    if v is not None and v.type == "call_expression" and _t(v.child_by_field_name("function"), self.src) == "new":
        v = next(iter(_named(v.child_by_field_name("arguments"))), None)
        return type_name(_t(v, self.src)) if v is not None else ("", "")
    ty = v.child_by_field_name("type") if v is not None and v.type == "composite_literal" else None
    return type_name(_t(ty, self.src)) if ty is not None and ty.type in ("type_identifier", "qualified_type", "generic_type") else ("", "")


def _go_local(self, name: str, typed: tuple[str, str]) -> None:
    """지역 변수의 타입을 적어 둔다"""
    fn = self._fn_stack[-1] if self._fn_stack else None
    if fn and fn.get("kind") != "file" and typed[0].isidentifier():
        fn["local_types"][name] = typed[0]
        if typed[1]:
            fn.setdefault("quals", {})[name] = typed[1]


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


def _go_func(self, node: Node, name: str, params, ptypes, kind: str, recv_var: str = ""):
    fn = self.new_function(name, node, params, kind=kind, param_types=ptypes)
    ret, q = _go_result(self, node)
    if ret:
        fn["ret"] = ret
    if self._go_quals or q:
        fn["quals"] = {**self._go_quals, **({"": q} if q else {})}
    if kind == "anon" and not recv_var:
        recv_var = next((f["recv_var"] for f in reversed(self._fn_stack) if f.get("recv_var")), "")                  # go func() { r.run() }(): 안쪽 함수도 같은 r 을 본다
    if recv_var and recv_var not in params:
        fn["recv_var"] = recv_var                    # 메서드 리시버: h.db → this.db
    body = node.child_by_field_name("body")
    fn["has_body"] = body is not None
    if body is not None:
        self._fn_stack.append(fn)
        self._go_web.enter(node, fn)
        res = node.child_by_field_name("result")
        outs = [x for p in _named(res) if p.type == "parameter_declaration" for x in p.children_by_field_name("name")] if res is not None and res.type == "parameter_list" else []
        if outs:
            fn["outs"] = outs                        # (out string, err error): 값 없이 return 해도 out 이 나간다
        self.visit_children(body, self.visit_go)
        if outs and any(d.type == "defer_statement" and any(checks.used(_t(d, self.src), _t(x, self.src)) for x in outs) for b in _named(body) for d in (b, *_named(b))):
            for x in outs:                           # defer func() { out = x }(): 돌려준 뒤에 바뀐다
                self.add_assign("<return>", x, fn["end_line"])
        self._fn_stack.pop()
        fn.pop("ptrs", None)
        fn.pop("outs", None)
    return fn


def go_closure(self, node: Node, name: str = "<anon>") -> dict:
    """익명 함수. 라우트에 바로 적은 처리 함수는 라우트를 만들면서 먼저 읽는다"""
    done = self.__dict__.setdefault("_go_done_lits", {})
    if self.cid(node) not in done:
        params, ptypes = _go_params(self, node.child_by_field_name("parameters"))
        done[self.cid(node)] = _go_func(self, node, name, params, ptypes, "anon")
        _inside(self, done[self.cid(node)])
    return done[self.cid(node)]


_GO_STD_PKGS = {"fmt", "http", "os", "io", "ioutil", "filepath", "path", "strings", "strconv", "bytes", "errors", "time", "log",
                 "json", "xml", "sql", "context", "sync", "url", "template", "html", "exec", "rand", "md5", "sha1", "sha256",
                 "hex", "base64", "regexp", "sort", "math", "bufio", "gin", "echo", "mux", "chi", "fiber", "zap", "logrus",
                 "uuid", "jwt", "bcrypt", "gorm", "sqlx", "redis", "mongo", "bson", "atomic", "unicode", "utf8", "reflect"}


def _go_imports(self, root: Node) -> tuple[dict, list]:
    """이 파일에서 쓰는 패키지 이름 → 경로, 이름 없이 쓰는 패키지(import . "x")"""
    out, dots = {}, []
    for n in _walk(root):
        if n.type != "import_spec":
            continue
        path, nm = _lit(self, n.child_by_field_name("path")) or "", n.child_by_field_name("name")
        alias, segs = _t(nm, self.src) if nm is not None else "", path.split("/")
        if alias == ".":
            dots.append(path)
        elif path and alias != "_":
            last = segs[-2] if len(segs) > 1 and segs[-1][:1] == "v" and segs[-1][1:].isdigit() else segs[-1]          # example.com/sdk/v2 의 이름은 sdk
            out[alias or last.split(".")[0].removeprefix("go-").replace("-", "_")] = {"pkg": path}
    return out, dots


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
                    said = _lit(self, v)
                    consts[_t(nm, self.src)] = True if said is None else said
    self._go_pkgs, self._go_consts = pkgs, consts
    if self._fn_stack:
        self._fn_stack[0]["imports"], dots = _go_imports(self, root)
        if dots:
            self._fn_stack[0]["wildcards"] = dots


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


def _go_fields(self, c: dict, st: Node) -> None:
    for fd in _walk(st):
        if fd.type == "field_declaration":
            ft = fd.child_by_field_name("type")
            tname = re.sub(r"^[*\[\]]+", "", _t(ft, self.src)).split(".")[-1] if ft is not None else ""
            names = [c2 for c2 in fd.children if c2.type == "field_identifier"]
            q = type_name(_t(ft, self.src))[1] if ft is not None else ""
            tag = _t(fd.child_by_field_name("tag"), self.src).strip("`") if fd.child_by_field_name("tag") is not None else ""
            for f in names:
                c["fields"][_t(f, self.src)] = tname
                self._field_holds(c, _t(f, self.src), ft, None)
                if tag and (marks := _go_tags(tag)):
                    c["field_annos"][_t(f, self.src)] = marks
                if tag and (left := typed.tagged(tag)) is not None and (c.get("holds") or {}).get(_t(f, self.src)) != 1:
                    c.setdefault("holds", {})[_t(f, self.src)] = left
            if not names and tname:           # 임베딩 → 상속처럼
                c["bases"].append(tname)
            if q:
                c.setdefault("quals", {}).update({_t(f, self.src): q for f in names} if names else {tname: q})


def visit_go(self: FileExtractor, node: Node):
    ty = node.type
    if node.parent is None:                                  # 심하게 깨진 파일은 맨 위 마디가 source_file 이 아니라 ERROR 다
        _go_prepass(self, node)
        self._go_web = Quiet() if self.plain else GoRouters(self)
        self.visit_children(node, self.visit_go)
        self._go_web.finish()
        return
    if ty == "type_declaration":
        for spec in _named(node):
            if spec.type != "type_spec":
                continue
            nm = spec.child_by_field_name("name")
            st = spec.child_by_field_name("type")
            if nm is None:
                continue
            c = _go_class(self, _t(nm, self.src))
            c["line"], c["end_line"] = spec.start_point[0] + 1, spec.end_point[0] + 1
            c["kind"] = "interface" if st is not None and st.type == "interface_type" else "class"
            if st is not None and st.type == "struct_type":
                _go_fields(self, c, st)
            elif c["kind"] == "interface":
                for m in _named(st):
                    if m.type in ("method_elem", "method_spec"):
                        c.setdefault("wants", []).append(_t(m.child_by_field_name("name"), self.src))
                    elif m.type in ("type_elem", "constraint_elem", "struct_elem") and "|" not in _t(m, self.src):
                        n, q = type_name(_t(m, self.src))
                        c["bases"].append(n)
                        if q:
                            c.setdefault("quals", {})[n] = q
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
        go_closure(self, node)
        return
    if ty == "for_statement" and (got := each.turn(node, "go")) is not None and got[1] is not None:
        names = [_t(c, self.src) for c in _named(got[0])]
        own = self._fn_stack[-1] if self._fn_stack else {}
        kind = str((own.get("local_types") or {}).get(_t(got[1], self.src)) or (own.get("param_types") or {}).get(_t(got[1], self.src)) or "")
        for i, nm in enumerate(names):                       # 배열의 몇째(i)는 보낸 쪽이 고른 값이 아니다. 헤더·쿼리 같은 표의 이름은 고른 값이다
            if nm != "_" and (i == 1 or kind.startswith("map[") or _t(got[1], self.src).endswith(("Query()", ".Header", ".Form", ".PostForm"))):
                self._turn(nm, got[1], node.start_point[0] + 1, keys=i == 0)
    if ty == "short_var_declaration" or ty == "assignment_statement":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        ls, rs = _named(left), _named(right)
        for i, lv in enumerate(ls):
            val = rs[i] if i < len(rs) else (rs[0] if len(rs) == 1 else None)
            self.add_assign(_go_target(self, lv), val, node.start_point[0] + 1)
            if lv.type == "identifier" and i < len(rs):
                _go_local(self, _t(lv, self.src), _go_made(self, val))
                _go_given(self, _t(lv, self.src), val)
            if i < len(rs):
                self._go_web.assign(_t(lv, self.src), val)
        self.visit_children(node, self.visit_go)
        return
    if ty == "var_spec":
        names = [c for c in node.children if c.type == "identifier"]
        val = node.child_by_field_name("value")
        vs = _named(val)
        vt = node.child_by_field_name("type")
        for i, nmn in enumerate(names):
            v = vs[i] if i < len(vs) else (vs[0] if len(vs) == 1 else None)
            typed = type_name(_t(vt, self.src)) if vt is not None else _go_made(self, v)
            if i < len(vs):
                self._go_web.assign(_t(nmn, self.src), v)
            if self._fn_stack and self._fn_stack[-1].get("kind") == "file":
                self._vars.put(self._fn_stack[-1]["id"], _t(nmn, self.src), v)
            if self._fn_stack and self._fn_stack[-1].get("kind") != "file":
                self.add_assign(_t(nmn, self.src), v, node.start_point[0] + 1,
                                self.clean_type(_t(vt, self.src)) if vt is not None else "")
                _go_local(self, _t(nmn, self.src), typed)
                _go_given(self, _t(nmn, self.src), v)
                if vt is not None and (shape := _go_shape(self, _t(nmn, self.src), vt)):
                    self._fn_stack[-1]["local_types"][_t(nmn, self.src)] = shape
            elif self._fn_stack and (typed[0] or v is not None and v.type == "call_expression"):         # 패키지 맨 위의 변수: var DB = store.New()
                self._fn_stack[0].setdefault("pkg_vars", {})[_t(nmn, self.src)] = [*typed, self.cid(v) if v is not None else ""]
            elif v is not None and v.type in ("interpreted_string_literal", "raw_string_literal") and self.classes is not None:
                self.__dict__.setdefault("_go_consts", {})[_t(nmn, self.src)] = _lit(self, v)
        self.visit_children(node, self.visit_go)
        return
    if ty == "send_statement" and node.child_by_field_name("channel") is not None and node.child_by_field_name("value") is not None:          # ch <- x
        self._acc_assign = True
        try:
            self.add_assign(_go_target(self, node.child_by_field_name("channel")), node.child_by_field_name("value"), node.start_point[0] + 1)
        finally:
            self._acc_assign = False
    if ty == "call_expression":
        if (lit := node.child_by_field_name("function")) is not None and lit.type == "func_literal":
            args, fn = _named(node.child_by_field_name("arguments")), go_closure(self, lit)
            self._called_here(fn, lit, args)
            if (own := next((c for c in reversed(self.calls) if c.get("target") == fn["id"]), None)) is not None:
                own["cid"] = self.cid(node)
                self._go_web.pass_on(node, args)             # func(g *gin.RouterGroup) { … }(r.Group("/api"))
        name, recv, args = _go_call_parts(self, node)
        if name:
            ctor = False
            self.add_call(node, name, _t(recv, self.src) if recv is not None else "", args,
                          kind="new" if ctor else "call")
            self._go_web.call(node, name, recv, args)
            var, asked = _go_filled(self, name, recv, args)
            if var:                                          # 채워지는 변수에 그 값을 대입한 것으로 적는다
                self.add_assign(var, args[0] if name == "Unmarshal" else node, node.start_point[0] + 1)
                got = self._fn_stack[-1]["assigns"][var][-1]
                got["fills"] = _t(node, self.src)[:80]
                if asked is not None and not got["sources"]:
                    got["sources"] = [_t(node, self.src)[:80]]
    if ty == "type_conversion_expression":                   # decode[OrderReq](r): 인자가 하나인 제네릭 호출
        name, pkg, args, _typ = _go_generic(self, node)
        if name:
            self.add_call(node, name, pkg, args, kind="call")
    if ty == "composite_literal":
        self._go_web.literal(node)
    if ty == "return_statement" and self._fn_stack[-1]["kind"] != "anon":
        got = self._go_web.value(next(iter(_named(next(iter(_named(node)), None))), None))
        if got is not None:
            self._go_web.give(got)
    self.visit_children(node, self.visit_go)


def _go_target(self, n: Node) -> str:
    t = self._bare(n).strip()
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


def _cs_gives(self: FileExtractor, prop: Node) -> list:
    """속성이 돌려주는 식들. 칸을 그대로 내주는 것(get; · get => cmd; · return this.cmd;)은 이름만 남는다"""
    out, todo = [], [c for c in _named(prop) if c.type == "arrow_expression_clause"]
    for acc in (a for c in _named(prop) if c.type == "accessor_list" for a in _named(c) if _t(a, self.src).lstrip().startswith("get")):
        todo += [c for c in _named(acc) if c.type in ("arrow_expression_clause", "block")]
    while todo:
        n = todo.pop()
        if n.type in ("return_statement", "arrow_expression_clause"):
            out += _named(n)[:1]
        elif n.type not in ("lambda_expression", "local_function_statement"):
            todo += _named(n)
    return [_named(x)[-1] if x.type == "member_access_expression" and _t(x, self.src).startswith("this.") else x for x in out]


def visit_csharp(self: FileExtractor, node: Node):
    ty = node.type
    if ty == "return_statement" and self._fn_stack[-1]["kind"] != "anon" and (got := self._cs_web.value(next(iter(_named(node)), None))) is not None:
        self._cs_web.give(got)
    if node.parent is None:
        self._cs_web = Quiet() if self.plain else CsRouters(self, _cs_call_parts, _cs_attrs)
        self.visit_children(node, self.visit_csharp)
        self._cs_web.finish()
        return
    if ty == "enum_declaration":
        self._enum(node)
    if ty in ("class_declaration", "interface_declaration", "record_declaration", "struct_declaration"):
        nm = node.child_by_field_name("name")
        bases = []
        bl = _first(node, ("base_list",))
        for b in _named(bl):
            bases.append(_t(b, self.src).split("<")[0].split(".")[-1])
        cls = {"name": _t(nm, self.src), "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
               "kind": "interface" if ty == "interface_declaration" else "class", "bases": bases, "fields": {},
               "field_annos": {}, "annotations": _cs_attrs(self, node), "methods": [], "end_line": node.end_point[0] + 1}
        self.classes.append(cls)
        self._cls_stack.append(cls)
        body = node.child_by_field_name("body")
        # 이 클래스의 속성 이름. 형과 이름이 같은 것(public Color Color)은 Color.Red 처럼 형으로 쓰인 것과 가릴 수 없어 뺀다
        self._cs_own.append({_t(p.child_by_field_name("name"), self.src) for p in _named(body) if p.type == "property_declaration" and p.child_by_field_name("name") is not None and
                             _t(p.child_by_field_name("name"), self.src) != self.clean_type(_t(p.child_by_field_name("type"), self.src))})
        born, pl = None, _first(node, ("parameter_list",))
        if held := [(p.child_by_field_name("name"), p.child_by_field_name("type")) for p in _named(pl) if p.type == "parameter" and p.child_by_field_name("name") is not None]:                   # record Job(string Cmd)
            born = self._born(node, [(_t(n, self.src), n, True) for n, _ in held], {_t(n, self.src): self.clean_type(_t(t, self.src)) for n, t in held}, pl)
            for n, t in held if ty == "record_declaration" else ():
                cls["fields"].setdefault(_t(n, self.src), self.clean_type(_t(t, self.src)))
            if (al := _first(bl, ("argument_list",)) if bl is not None else None) is not None:
                self._fn_stack.append(born)
                self.add_call(bl, "super", "", [a.named_children[-1] for a in _named(al) if a.named_children], kind="new")
                self._fn_stack.pop()
        self.__dict__.setdefault("_cs_made", []).append(born)
        if body is not None:
            self.visit_children(body, self.visit_csharp)
        self._cs_made.pop()
        self._cs_own.pop()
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
                self._field_holds(cls, _t(nm, self.src), tyn, node)
                if any(x.type not in ("identifier", "this_expression") for x in _cs_gives(self, node)):              # public string Full => Cmd + " " + Note;
                    cls.setdefault("computed", []).append(_t(nm, self.src))
                    if len(said := " ".join(_t(x, self.src) for x in _cs_gives(self, node))) < 300 and "User" in said:          # protected Guid Me => Guid.Parse(User.FindFirstValue(…))
                        cls.setdefault("gives", {})[_t(nm, self.src)] = said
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
                        self._field_holds(cls, _t(nm, self.src), tyn, None)
                        if annos:
                            cls["field_annos"][_t(nm, self.src)] = annos
                        val = next((c for c in _named(d) if nm is None or c.start_byte != nm.start_byte), None)
                        if val is not None and val.type in ("string_literal", "verbatim_string_literal"):
                            cls.setdefault("consts", {})[_t(nm, self.src)] = _t(val, self.src)[:300]
                            if any(_t(c, self.src) in ("const", "readonly") for c in node.children if c.type == "modifier"):
                                cls.setdefault("firm", []).append(_t(nm, self.src))              # string cmd = ""; 은 나중에 바뀔 수 있다
                        elif val is not None and nm is not None and self._cs_made[-1] is not None:               # class Job(string q) { string cmd = q.Trim(); }
                            self._fn_stack.append(self._cs_made[-1])
                            self.add_assign("this." + _t(nm, self.src), val, d.start_point[0] + 1)
                            self._fn_stack.pop()
        return
    if ty in _CS_FN:
        nm = node.child_by_field_name("name")
        name = _t(nm, self.src) if nm is not None else "<ctor>"
        if ty == "constructor_declaration":
            name = "<init>"
        params, ptypes, pannos = _cs_params(self, node.child_by_field_name("parameters"))
        fn = self.new_function(name, node, params, kind="method" if self._cls_stack else "function",
                               annotations=_cs_attrs(self, node), param_types=ptypes, param_annos=pannos)
        mods = {_t(c, self.src) for c in node.children if c.type == "modifier"}
        if ty == "method_declaration" and "public" not in mods and not (self._cls_stack and self._cls_stack[-1].get("kind") == "interface"):              # 아무것도 안 적으면 private 이다
            fn["visibility"] = "protected" if "protected" in mods else "internal" if "internal" in mods else "private"
        if params and any(_t(p, self.src).startswith("this ") for p in _named(node.child_by_field_name("parameters"))[:1]):
            fn["ext"] = True                                 # 확장 메서드: static R F(this T x, …) 를 x.F(…) 로 부른다
        rt = node.child_by_field_name("returns") or node.child_by_field_name("type")
        if rt is not None:
            fn["ret"] = self.clean_type(_t(rt, self.src))
        body = node.child_by_field_name("body")
        fn["has_body"] = body is not None
        if ty == "constructor_declaration" and (up := _first(node, ("constructor_initializer",))) is not None and (al := _first(up, ("argument_list",))) is not None and _named(al):              # : base(q) · : this(q, 1)
            self._fn_stack.append(fn)
            self.add_call(up, "this" if _t(up, self.src).lstrip(": ").startswith("this") else "super", "", [a.named_children[-1] for a in _named(al) if a.named_children], kind="new")
            self._fn_stack.pop()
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
        cs_closure(self, node)
        return
    if ty == "foreach_statement" and (got := each.turn(node, "csharp")) is not None:
        for nm in each.names_in(got[0], self.src):
            self._turn(nm, got[1], node.start_point[0] + 1)
    if ty == "variable_declarator":
        nm = node.child_by_field_name("name")
        val = next((c for c in _named(node) if (nm is None or c.start_byte != nm.start_byte) and c.type not in ("bracketed_argument_list",)), None)
        if nm is None and (many := _first(node, ("tuple_pattern",))) is not None:                    # var (a, b) = (cmd, 1)
            val = _named(node)[-1]
            parts = [_named(c)[-1] for c in _named(val) if c.type == "argument" and _named(c)] if val.type == "tuple_expression" else []
            names = each.names_in(many, self.src)
            for i, x in enumerate(names):
                self._turn(x, parts[i] if len(parts) == len(names) else val, node.start_point[0] + 1)
        if nm is not None:
            vd = node.parent
            tyn = vd.child_by_field_name("type") if vd is not None and vd.type == "variable_declaration" else None
            self.add_assign(_t(nm, self.src), val, node.start_point[0] + 1,
                            self.clean_type(_t(tyn, self.src)) if tyn is not None and tyn.type != "implicit_type" else "")
            if val is not None:
                self._cs_web.assign(_t(nm, self.src), val)
        self.visit_children(node, self.visit_csharp)
        return
    if ty == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None:
            tgt = self._bare(left).strip()
            if node.parent is None or node.parent.type != "initializer_expression":              # new Job { Cmd = cmd }: Cmd 는 이 함수의 변수가 아니다
                self.add_assign(tgt, right, node.start_point[0] + 1)
            self._cs_web.assign(tgt, right)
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
            self._cs_web.call(node, name, recv, args)
            if args:
                self._hand(name, recv, args, {a.id: cs_closure(self, a)["id"] for a in args if a.type in ("lambda_expression", "anonymous_method_expression")})
                self._later(name, _t(recv, self.src) if recv is not None else "", args)
            if name in ("TryUpdateModelAsync", "TryUpdateModel", "UpdateModel") and args and args[0].type in ("identifier", "argument") and _t(args[0], self.src).isidentifier() and self._fn_stack:
                var = _t(args[0], self.src)                  # await TryUpdateModelAsync(order): 요청의 값으로 order 를 채운다
                self.add_assign(var, node, node.start_point[0] + 1)
                self._fn_stack[-1]["assigns"][var][-1]["sources"] = [_t(node, self.src)[:80]]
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


def _go_tags(tag: str) -> list:
    """`json:"post_id,omitempty" form:"id" binding:"required"` → [{json, ["post_id"]}, {form, ["id"]}]"""
    out = []
    for w in ("json", "form", "query", "uri", "param", "header", "path"):
        i = tag.find(w + ':"')
        if i == 0 or i > 0 and tag[i - 1] == " ":
            v = tag[i + len(w) + 2:].split('"')[0].split(",")[0]
            if v:
                out.append({"name": w, "args": [v], "kv": {}, "line": 0})
    return out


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
        if f["id"] not in cls["methods"] or f["name"] in ("<init>",) or f["kind"] == "anon":                # x => x.Id == id 는 기능이 아니다
            continue
        verbs = [a for a in f["annotations"] if a["name"] in _CS_VERB_ATTR]
        if not verbs and not croutes:
            continue
        if any(a["name"] == "NonAction" for a in f["annotations"]) or f.get("visibility"):               # 공개하지 않은 메서드는 주소를 갖지 않는다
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


def _inside(self, fn: dict) -> None:
    """이 익명 함수를 적은 함수가 그것을 부른다고 본다 (맨 위에 적은 것은 적은 함수가 없다)"""
    if self._fn_stack and self._fn_stack[-1].get("kind") != "file":
        self.calls.append({"caller": self._fn_stack[-1]["id"], "name": fn["name"], "recv": "<inline>", "args": [], "line": fn["line"], "code": self.code_line(fn["line"]), "kind": "inline", "target": fn["id"]})


def cs_closure(self, node: Node) -> dict:
    """람다. 라우트에 바로 적은 처리 함수는 라우트를 만들면서 먼저 읽는다"""
    done = self.__dict__.setdefault("_cs_done", {})
    if self.cid(node) in done:
        return done[self.cid(node)]
    plist = node.child_by_field_name("parameters")
    params, ptypes, pannos = _cs_params(self, plist) if plist is not None and plist.type == "parameter_list" else \
        ([_t(plist, self.src)] if plist is not None else [], {}, [])
    fn = done[self.cid(node)] = self.new_function("<anon>", node, params, kind="anon", annotations=_cs_attrs(self, node), param_types=ptypes, param_annos=pannos)
    _inside(self, fn)
    body = node.child_by_field_name("body")
    if body is not None:
        self._fn_stack.append(fn)
        if body.type != "block":                             # db => db.Boats.ToList(): 본문이 곧 부르기다
            self.add_assign("<return>", body, body.start_point[0] + 1)
            self.visit_csharp(body)
        else:
            self.visit_children(body, self.visit_csharp)
        self._fn_stack.pop()
    return fn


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


def _rb_tails(node: Node, depth: int = 0) -> list:
    """이 묶음이 돌려주는 식들: 마지막 식. if · case 로 끝나면 갈래마다의 마지막 식, rescue 가 있으면 그것까지"""
    kids = [c for c in _named(node) if c.type not in ("comment", "heredoc_body", "block_parameters")]
    main = [c for c in kids if c.type not in ("rescue", "ensure", "else")]
    out = _rb_tail(main[-1], depth) if main else []
    for c in kids if depth < 6 else ():
        if c.type == "else" or c.type == "rescue" and (c := c.child_by_field_name("body")) is not None:
            out += _rb_tails(c, depth + 1)
    return out


def _rb_tail(ex: Node, depth: int) -> list:
    if depth > 6 or ex.type in ("return", "while", "until", "for", "method", "class", "module"):
        return []
    if ex.type in ("if", "unless", "elsif"):
        out = []
        for part in (ex.child_by_field_name("consequence"), ex.child_by_field_name("alternative")):
            if part is not None:
                out += _rb_tail(part, depth + 1) if part.type == "elsif" else _rb_tails(part, depth + 1)
        return out
    if ex.type == "case":
        return [x for c in _named(ex) if (b := c if c.type == "else" else c.child_by_field_name("body") if c.type == "when" else None) is not None for x in _rb_tails(b, depth + 1)]
    if ex.type in ("begin", "parenthesized_statements"):
        return _rb_tails(ex, depth + 1)
    if ex.type in ("if_modifier", "unless_modifier", "rescue_modifier"):
        return _rb_tail(b, depth + 1) if (b := ex.child_by_field_name("body")) is not None else []
    return [ex]


def visit_ruby(self: FileExtractor, node: Node):
    ty = node.type
    if ty in ("class", "module"):
        nm = node.child_by_field_name("name")
        sup = node.child_by_field_name("superclass")
        bases = [_rb_const(self, _first(sup, ("constant", "scope_resolution")))] if sup is not None else []
        full = _t(nm, self.src)
        cls = {"name": full.split("::")[-1], "fqn": full, "repo": self.repo, "file": self.rel, "line": node.start_point[0] + 1,
               "kind": "class" if ty == "class" else "module", "bases": [b for b in bases if b], "fields": {},
               "field_annos": {}, "annotations": [], "methods": [], "filters": [], "end_line": node.end_point[0] + 1}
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
    if ty == "call" and self._cls_stack and _t(node.child_by_field_name("method"), self.src) in ("attr_reader", "attr_accessor", "attr_writer"):
        for a in _named(node.child_by_field_name("arguments")):
            self._cls_stack[-1]["fields"][_t(a, self.src).strip(":'\"")] = ""
    if ty in ("method", "singleton_method"):
        nm = node.child_by_field_name("name")
        params, ptypes = _rb_params(self, node.child_by_field_name("parameters"))
        vis = self.__dict__.get("_rb_private", set())
        fn = self.new_function(_t(nm, self.src), node, params, kind="method" if self._cls_stack else "function",
                               param_types=ptypes)
        if self._cls_stack and self._cls_stack[-1]["name"] in vis:
            fn["private"] = True
        if ty == "singleton_method" and fn["name"] == "included" and self._cls_stack:
            self.__dict__.setdefault("_rb_into", set()).add(fn["id"])
        body = node.child_by_field_name("body")
        fn["has_body"] = body is not None
        if body is not None:
            self._fn_stack.append(fn)
            for ex in _rb_tails(body) if body.type == "body_statement" else []:                                # 루비 암묵 반환: 마지막 식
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
        up = node.parent
        params, _pt = _rb_params(self, (up if up is not None and up.type == "lambda" else node).child_by_field_name("parameters"))          # ->(c) { … }
        fn = self.new_function("<anon>", node, params, kind="anon")
        _inside(self, fn)
        up = node.parent
        if up is not None and up.type == "call" and self._cls_stack and self._cls_stack[-1]["kind"] == "module":
            said, to = _t(up.child_by_field_name("method"), self.src), up.child_by_field_name("receiver")
            if _rb_declares(self) and (said == "included" and to is None or said == "class_eval" and to is not None):
                self.__dict__.setdefault("_rb_into", set()).add(fn["id"])
        if up is not None and up.type == "call" and up.child_by_field_name("receiver") is not None:
            self._hand(_t(up.child_by_field_name("method"), self.src), up.child_by_field_name("receiver"), [], {node.id: fn["id"]}, node)
        self._fn_stack.append(fn)
        for ex in _rb_tails(node.child_by_field_name("body") or node):
            self.add_assign("<return>", ex, ex.start_point[0] + 1)
        self.visit_children(node, self.visit_ruby)
        self._fn_stack.pop()
        return
    if ty == "for" and (got := each.turn(node, "ruby")) is not None:
        for nm in each.names_in(got[0], self.src):
            self._turn(nm, _named(got[1])[0] if got[1].type == "in" and _named(got[1]) else got[1], node.start_point[0] + 1)
    if ty == "binary" and _t(node.child_by_field_name("operator"), self.src) == "<<" and (to := node.child_by_field_name("left")) is not None and to.type in ("identifier", "instance_variable"):
        self._acc_assign = True                              # parts << x
        try:
            self.add_assign(_t(to, self.src).replace("@", "this."), node.child_by_field_name("right"), node.start_point[0] + 1)
        finally:
            self._acc_assign = False
    if ty in ("assignment", "operator_assignment"):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None and left.type == "left_assignment_list" and right is not None:                 # a, b = params[:pair]
            names, vals = each.names_in(left, self.src), _named(right) if right.type in ("right_assignment_list", "array") else []
            for i, x in enumerate(names):
                self._turn(x, vals[i] if len(vals) == len(names) else right, node.start_point[0] + 1)
        elif left is not None:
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
            if self._cls_stack and _rb_declares(self):
                if name in _RB_FILTERS:
                    _rb_filter_decl(self, name, args, names)
                elif name == "allow_unauthenticated_access" and recv is None:          # Rails 8 이 만들어 주는 로그인 모듈의 선언
                    _rb_filter_decl(self, "skip_before_action", args, names, ("require_authentication",))
                elif name in ("include", "prepend") and recv is None:                  # 나중에 넣은 것이 앞선다
                    for a in args:
                        if a.type in ("constant", "scope_resolution"):
                            self._cls_stack[-1]["uses"] = [_rb_const(self, a), *self._cls_stack[-1].get("uses", ())]
            ctor = name == "new" and recv is not None and recv.type in ("constant", "scope_resolution")
            self.add_call(node, _rb_const(self, recv) if ctor else name, "new" if ctor else (_t(recv, self.src) if recv is not None else ""),
                          args, kind="new" if ctor else "call", arg_names=names)
            if args and not ctor:
                if args[-1].type == "block_argument":
                    self._hand(name, recv, args[-1:])
                self._later(name, _t(recv, self.src) if recv is not None else "", args)
            _rb_route(self, node, name, recv, args, names)
    elif ty == "yield" and self._fn_stack:                   # 받은 블록을 부른다
        self.add_call(node, "yield", "", _named(_first(node, ("argument_list",))), kind="call")
    elif ty in ("subshell",) and self._fn_stack:
        # `cmd #{x}` 백틱 / %x() → 명령 실행
        self.add_call(node, "`", "", [node], kind="call")
    elif ty == "element_reference" and _t(node.named_children[0], self.src) == "Dir":            # Dir["*.rb"] 은 Dir.glob 이다
        self.add_call(node, "[]", "Dir", node.named_children[1:], kind="call")
    elif ty == "element_reference" and node.named_children[0].type == "identifier" and self._vars._find(_t(node.named_children[0], self.src))[1]:          # run[x] 도 run.call(x) 다
        self.add_call(node, "[]", _t(node.named_children[0], self.src), node.named_children[1:], kind="call")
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
    return (_t(meth, self.src) if meth is not None else "call" if recv is not None and al is not None else ""), recv, args, names          # run.(x) 는 run.call(x) 다


_RB_LIST = ("array", "symbol_array", "string_array")         # [:a, :b] · %i[a b] · %w[a b]


def _rb_declares(self) -> bool:
    """클래스의 몸에서 도는 자리인가. 모듈의 included do … end 와 def self.included(base) 안은 그 모듈을 넣은 클래스의 몸이다"""
    top = self._fn_stack[-1] if self._fn_stack else None
    return top is None or top.get("kind") == "file" or top["id"] in self.__dict__.get("_rb_into", ())


def _rb_filter_decl(self, name: str, args, names, given=()):
    cls = self._cls_stack[-1]
    only = except_ = None
    filt, cond = [*given], {}
    for a, nm in zip(args, names):
        if nm == "only":
            only = [_t(x, self.src).lstrip(":").strip("'\"") for x in (_named(a) if a.type in _RB_LIST else [a])]
        elif nm == "except":
            except_ = [_t(x, self.src).lstrip(":").strip("'\"") for x in (_named(a) if a.type in _RB_LIST else [a])]
        elif nm in ("if", "unless"):
            cond[nm] = _t(a, self.src)[:200]
        elif nm is None and a.type in ("simple_symbol", "symbol"):
            filt.append(_t(a, self.src).lstrip(":"))
        elif a.type in ("lambda", "block", "do_block"):      # before_action -> { doorkeeper_authorize! :write } · before_action do authenticate!(:admin) end
            b = a.child_by_field_name("body")
            b = b.child_by_field_name("body") if b is not None and b.type in ("block", "do_block") else b
            one = _named(b)[0] if b is not None and len(_named(b)) == 1 else None
            if one is not None and (one.type == "identifier" or one.type == "call" and one.child_by_field_name("receiver") is None):
                filt.append(_t(one.child_by_field_name("method") or one, self.src))
    for f in filt:
        cls["filters"].append({"kind": "skip" if name.startswith("skip") else "add", "name": f, "only": only, "except": except_, "cond": cond})


def _rb_apply_filters(self, cls: dict):
    """before_action :authenticate_user!, only: [...] → 메서드 어노테이션 (only/except 반영). 클래스 전체 필터는 클래스 어노테이션.
    같은 이름을 다시 적으면 앞의 것은 없어지고 마지막 것만 남는다 (Rails)"""
    last = {flt["name"]: flt for flt in cls.get("filters", []) if flt["kind"] == "add"}
    cls["filters"] = [flt for flt in cls.get("filters", []) if flt["kind"] != "add" or last[flt["name"]] is flt]
    for flt in cls.get("filters", []):
        if flt["kind"] == "add" and not flt["only"] and not flt["except"]:
            cls["annotations"].append({"name": flt["name"], "args": [], "kv": {"filter": "before_action", **flt["cond"]}, "line": cls["line"]})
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
                names.append((flt["name"], flt["cond"]))
        f["annotations"] = list(f["annotations"]) + [{"name": n, "args": [], "kv": {"filter": "before_action", **c}, "line": f["line"]}
                                                     for n, c in names if n not in skipped]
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
        arr_t = _RB_LIST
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
        on = next((_lit(self, a) for a, nm in zip(args, names) if nm == "on"), None)
        if on in ("member", "collection") and stack and stack[-1].get("ctl"):          # post :redeem, on: :member → /gift_cards/{id}/redeem
            prefix = "".join(e["path"] for e in stack[:-1] if e["path"] != "/") + stack[-1][on]
            for a in args[1:]:                               # get :preview, :print, on: :member
                if a.type == "simple_symbol" and a.parent is not None and a.parent.type == "argument_list" and (more := _lit(self, a)):
                    self.routes.append(_rb_route_dict(self, node, name.upper(), f"{prefix}/{more}", stack[-1]["ctl"], more, modp))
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
    return {"framework": "rails", "method": meth, "path": re.sub(r"/+", "/", path), "handler_cls": cls, "handler_ref": act, "handler": ctl,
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
            init = n.child_by_field_name("initializer") or _first(n, ("initializer_expression",))
            args = [*args, *(x.child_by_field_name("right") if x.type == "assignment_expression" else x for x in _named(init))] if init is not None else args          # new Job { Cmd = cmd } · new List<string> { cmd }
            return (_t(tyn, self.src).split("<")[0].split(".")[-1] if tyn is not None else ""), [(a, "args") for a in args]
        if n.type == "cast_expression":
            t = _t(n.child_by_field_name("type"), self.src).strip().lower()
            if t in self._NUM_CAST or t in ("int", "long", "guid", "decimal"):
                return "cast:" + t, [(n.child_by_field_name("value"), "args")]
    if fam == "ruby" and n.type == "call":
        name, recv, args, _nm = _rb_call_parts(self, n)
        if name in ("to_i", "to_f", "to_r", "to_c"):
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
            if ex is not None and ex.type in ("this", "this_expression") and nm is not None:
                add("this." + _t(nm, self.src), owner)
                return True
            if ex is not None and ex.type == "identifier" and nm is not None:
                en = _t(ex, self.src)
                fn = self._fn_stack[-1] if self._fn_stack else {}
                if en[:1].isupper() and en not in fn.get("assigns", {}) and en not in fn.get("params", []) and en not in (self._cs_own[-1] if self._cs_own else ()):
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
        if ty == "identifier" and self._cls_stack and _t(n, self.src) in (self._cls_stack[-1].get("firm") or ()):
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
    E.EXT_TO_LANG.update({".go": "go", ".cs": "csharp", ".rb": "ruby", ".ru": "ruby"})
    E.SOURCE_PATTERNS["go"] = re.compile(_GO_SRC + "|" + E.LLM_ASK["go"])
    E.SOURCE_PATTERNS["csharp"] = re.compile(_CS_SRC + "|" + E.LLM_ASK["csharp"])
    E.SOURCE_PATTERNS["ruby"] = re.compile(_RB_SRC)
    FileExtractor.visit_go = visit_go
    FileExtractor.go_closure = go_closure
    FileExtractor.cs_closure = cs_closure
    FileExtractor.visit_csharp = visit_csharp
    FileExtractor.visit_ruby = visit_ruby
    FileExtractor._call_name_more = _call_name_more
    FileExtractor._expr_more = _expr_more
    FileExtractor._CALL_TYPES = FileExtractor._CALL_TYPES | {"invocation_expression", "call"}
