"""C / C++ (.c .h .cc .cpp .cxx .hpp .hh) 추출기.

FileExtractor 에 visit_c 를 붙인다 (C 와 C++ 는 같은 계열 "c"). 결과 형식(함수/호출/대입/클래스)은 다른 언어와 같아서
그래프·역추적을 그대로 쓴다. C 고유의 것:

  - 출력 버퍼: recv(fd, buf, n, 0) / fgets(buf, n, f) / scanf("%d", &x) → buf, x 에 그 호출이 대입된 것으로 기록
  - 복사 함수: strcpy(dst, src) / snprintf(dst, n, fmt, a) / memcpy(dst, src, n) → dst 에 그 호출이 대입(누적)
  - 메모리 안전성·형식 문자열은 구문 문맥(고정 크기 지역 배열, sizeof, 앞선 길이 검사)이 있어야 판단할 수 있으므로
    추출 단계에서 확인하고, 확인된 것만 '!이름' 가상 호출로 남긴다 (sinks.py 의 c-* 규칙이 이 가상 호출을 본다).
    가상 호출의 인자는 '외부 값이어야 문제가 되는 식'(복사 원본, 크기, 형식 문자열)이다 → 역추적이 출처를 확인한다.
"""
from __future__ import annotations

import re

from tree_sitter import Node

from .extract import FileExtractor, _t

_IDENT = re.compile(r"[A-Za-z_]\w*")


def _named(n: Node | None) -> list[Node]:
    return list(n.named_children) if n is not None else []


def _walk(n: Node):
    st = [n]
    while st:
        x = st.pop()
        yield x
        st.extend(reversed(x.children))


# ----------------------------------------------------------------------------- 타입 / 선언자
_INT_WORDS = frozenset((
    "unsigned", "signed", "short", "long", "int", "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "off_t",
    "off64_t", "pid_t", "uid_t", "gid_t", "time_t", "socklen_t", "bool", "_Bool", "uint", "ulong", "ushort", "u8", "u16",
    "u32", "u64", "s8", "s16", "s32", "s64", "DWORD", "WORD", "BOOL", "UINT", "ULONG", "LONG", "INT", "SIZE_T", "float",
    "double", "const", "volatile", "register", "static", "mode_t", "dev_t", "ino_t", "nfds_t", "in_port_t", "uint8", "uint16",
    "uint32", "uint64", "int8", "int16", "int32", "int64", "u_int", "u_long", "u_short", "u_char", "wchar_t", "char16_t",
    "char32_t", "byte", "uchar", "gint", "guint", "gsize", "gssize", "gboolean", "glong", "gulong"))


def _is_int_type(text: str) -> bool:
    """포인터가 아닌 정수/실수 타입인가 (unsigned long, size_t, uint32_t …). 문자열 로직 (정규식 없음)."""
    toks = text.replace("\t", " ").split()
    if not toks:
        return False
    for w in toks:
        if w in _INT_WORDS:
            continue
        if w.endswith("_t") and (w.startswith("int") or w.startswith("uint")) and w[3 if w.startswith("int") else 4:-2].isdigit():
            continue
        return False
    return True


def _c_type(text: str, indirect: bool) -> str:
    """파라미터/지역 변수 타입 표기. 포인터·배열·참조는 뒤에 * 를 붙인다 (값을 담을 수 있음).
    포인터가 아닌 숫자 타입은 'int' (역추적에서 문자열 주입 불가로 본다), 단독 char 는 'char'."""
    t = " ".join(text.split())
    for q in ("const ", "volatile ", "struct ", "class ", "enum ", "union ", "register ", "static "):
        t = t.replace(q, "")
    t = t.strip()
    if indirect:
        return (t.split("::")[-1].split("<")[0].strip() or "void") + "*"
    if t == "char" or t in ("unsigned char", "signed char"):
        return "char"
    if _is_int_type(t):
        return "int"
    return t.split("::")[-1].split("<")[0].strip()


_DECL_NAME = ("identifier", "field_identifier", "qualified_identifier", "destructor_name", "operator_name", "type_identifier",
              "template_function", "operator_cast")


def _unwrap_decl(d: Node | None):
    """선언자를 풀어서 (이름 노드, 간접 여부, 배열 선언자, 함수 선언자) 를 돌려준다."""
    indirect, arr, func = False, None, None
    hops = 0
    while d is not None and hops < 12:
        hops += 1
        t = d.type
        if t in _DECL_NAME:
            return d, indirect, arr, func
        if t in ("pointer_declarator", "reference_declarator", "abstract_pointer_declarator"):
            indirect = True
        elif t == "array_declarator":
            if arr is None:
                arr = d
        elif t == "function_declarator":
            if func is None:
                func = d
        nd = d.child_by_field_name("declarator")
        if nd is None:
            nd = next((c for c in d.named_children if c.type.endswith("declarator") or c.type in _DECL_NAME), None)
        d = nd
    return None, indirect, arr, func


def _c_params(self, plist: Node | None, knr: bool = False):
    params, ptypes = [], {}
    variadic = valist = False
    if plist is None:
        return params, ptypes, variadic, valist
    for p in plist.children:
        if p.type in ("variadic_parameter", "..."):
            variadic = True
            continue
        if p.type == "identifier":                    # 옛 방식 정의 f(a, b) int a; char *b; { … } — 자료형은 뒤따르는 선언에 있다
            params.append(_t(p, self.src))
            continue
        if knr and p.type == "parameter_declaration" and p.child_by_field_name("declarator") is None:
            params.append(_t(p, self.src).strip())    # 선언으로 잘못 읽힌 옛 방식 정의: 이름이 자료형 자리에 들어가 있다
            continue
        if p.type not in ("parameter_declaration", "optional_parameter_declaration", "variadic_parameter_declaration"):
            continue
        if p.type == "variadic_parameter_declaration":
            variadic = True                           # C++ 매개변수 팩 (Args... args): printf 식 래퍼
        ty = p.child_by_field_name("type")
        tt = _t(ty, self.src)
        nm, indirect, arr, func = _unwrap_decl(p.child_by_field_name("declarator"))
        if "va_list" in tt:
            valist = True
        if nm is None:
            if tt.strip() == "void" and not indirect:
                continue                              # f(void)
            params.append(f"_{len(params)}")
            continue
        pn = _t(nm, self.src)
        params.append(pn)
        ptypes[pn] = _c_type(tt, indirect or arr is not None or func is not None)
    return params, ptypes, variadic, valist


def _c_class(self, name: str, node: Node | None = None) -> dict:
    for c in self.classes:
        if c["name"] == name:
            return c
    c = {"name": name, "repo": self.repo, "file": self.rel, "line": (node.start_point[0] + 1) if node is not None else 1,
         "kind": "class", "bases": [], "fields": {}, "field_annos": {}, "annotations": [], "methods": []}
    self.classes.append(c)
    return c


# ----------------------------------------------------------------------------- 식 도우미
def _strip(n: Node | None) -> Node | None:
    """괄호·형 변환을 벗긴다"""
    hops = 0
    while n is not None and hops < 12:
        hops += 1
        if n.type == "parenthesized_expression":
            k = n.named_children
            n = k[0] if k else None
        elif n.type == "cast_expression":
            n = n.child_by_field_name("value")
        else:
            break
    return n


def _root_name(self, n: Node | None) -> str:
    """대입 대상/출력 인자의 뿌리 변수 이름: buf, &buf, *p, buf[i], buf + n → buf / p->x → p.x / this->x → this.x. 없으면 ''"""
    hops = 0
    while n is not None and hops < 16:
        hops += 1
        n = _strip(n)
        if n is None:
            return ""
        t = n.type
        if t == "identifier":
            return _t(n, self.src)
        if t == "pointer_expression":
            n = n.child_by_field_name("argument")
        elif t == "subscript_expression":
            n = n.child_by_field_name("argument")
        elif t == "binary_expression":
            n = n.child_by_field_name("left")
        elif t == "update_expression":
            n = n.child_by_field_name("argument")
        elif t == "field_expression":
            arg, fld = _strip(n.child_by_field_name("argument")), n.child_by_field_name("field")
            if arg is not None and fld is not None and arg.type == "this":
                return "this." + _t(fld, self.src)
            if arg is not None and fld is not None and arg.type == "identifier":
                return _t(arg, self.src) + "." + _t(fld, self.src)
            n = arg
        else:
            return ""
    return ""


def _lit_text(self, n: Node | None) -> str | None:
    """문자열 리터럴(이어 붙인 것 포함)이면 따옴표 안의 원문, 아니면 None"""
    n = _strip(n)
    if n is None:
        return None
    if n.type in ("string_literal", "raw_string_literal"):
        t = _t(n, self.src)
        a, b = t.find('"'), t.rfind('"')
        return t[a + 1:b] if 0 <= a < b else ""
    if n.type == "concatenated_string":
        parts = [_lit_text(self, c) for c in n.named_children]
        return "".join(p for p in parts if p is not None)      # PRIu64 같은 매크로 조각은 건너뜀
    return None


_L10N = frozenset(("_", "N_", "gettext", "dgettext", "dcgettext", "ngettext", "tr", "QT_TR_NOOP", "T_", "gettext_noop"))


def _literalish(self, n: Node | None, depth: int = 0) -> bool:
    """형식 인자가 (항상) 리터럴인가: "x", "a" "b", c ? "a" : "b", _("x"), 대문자 매크로 상수"""
    n = _strip(n)
    if n is None or depth > 4:
        return False
    if n.type in ("string_literal", "raw_string_literal", "concatenated_string"):
        return True
    if n.type == "conditional_expression":
        return _literalish(self, n.child_by_field_name("consequence"), depth + 1) and \
            _literalish(self, n.child_by_field_name("alternative"), depth + 1)
    if n.type == "call_expression":
        name, _recv, args, _sc = _c_call_parts(self, n)
        return name in _L10N and bool(args) and all(_literalish(self, a, depth + 1) for a in args[-2:])
    if n.type == "identifier":
        t = _t(n, self.src)
        return len(t) >= 2 and t.upper() == t and t[0].isalpha() and t not in self._local_upper()
    return False


def _fmt_convs(fmt: str):
    """printf/scanf 형식 문자열의 변환 지정자: (문자, 자릿수로 준 폭 있음, 정밀도 있음, * 개수, 폭 자리의 *, 할당형 %ms)"""
    i, n = 0, len(fmt)
    while i < n:
        if fmt[i] != "%":
            i += 1
            continue
        i += 1
        if i < n and fmt[i] == "%":
            i += 1
            continue
        while i < n and fmt[i] in "-+ #0'":
            i += 1
        stars, wstar, width, prec = 0, False, False, False
        if i < n and fmt[i] == "*":
            stars, wstar = 1, True
            i += 1
        while i < n and fmt[i].isdigit():
            width = True
            i += 1
        if i < n and fmt[i] == ".":
            prec = True
            i += 1
            if i < n and fmt[i] == "*":
                stars += 1
                i += 1
            while i < n and fmt[i].isdigit():
                i += 1
        while i < n and fmt[i] in "hlLqjzt":
            i += 1
        alloc = False
        if i + 1 < n and fmt[i] in "ma" and fmt[i + 1] in "s[":
            alloc = True
            i += 1
        if i >= n:
            break
        c = fmt[i]
        i += 1
        if c == "[":
            if i < n and fmt[i] == "^":
                i += 1
            if i < n and fmt[i] == "]":
                i += 1
            while i < n and fmt[i] != "]":
                i += 1
            i += 1
        yield c, width, prec, stars, wstar, alloc


# ----------------------------------------------------------------------------- 호출 분해
_CASTS = ("static_cast", "reinterpret_cast", "const_cast", "dynamic_cast")


def _c_call_parts(self, n: Node):
    """(이름, 수신자 노드, 인자 노드들, 범위 텍스트). std:: 와 전역(::) 범위는 수신자 없음으로 본다."""
    fnode = n.child_by_field_name("function")
    args = _named(n.child_by_field_name("arguments"))
    args = [a for a in args if a.type != "comment"]
    if fnode is None:
        return "", None, args, ""
    t = fnode.type
    if t == "identifier":
        return _t(fnode, self.src), None, args, ""
    if t == "field_expression":
        fld = fnode.child_by_field_name("field")
        if fld is not None and fld.type == "template_method":
            fld = fld.child_by_field_name("name")
        return _t(fld, self.src), fnode.child_by_field_name("argument"), args, ""
    if t in ("qualified_identifier", "scoped_identifier"):
        nm = fnode.child_by_field_name("name")
        sc = fnode.child_by_field_name("scope")
        hops = 0
        while nm is not None and nm.type in ("qualified_identifier", "template_function") and hops < 8:
            hops += 1
            nm = nm.child_by_field_name("name")
        scope = _t(sc, self.src) if sc is not None else ""
        full = _t(fnode, self.src)
        if "::" in full:
            scope = full.rsplit("::", 1)[0].strip()
        if scope in ("std", ""):
            scope = ""
        return (_t(nm, self.src).split("<")[0] if nm is not None else ""), None, args, scope[:80]
    if t == "template_function":
        return _t(fnode.child_by_field_name("name"), self.src), None, args, ""
    return "", None, args, ""


def _c_call_name(self: FileExtractor, n: Node):
    ty = n.type
    if ty == "call_expression":
        name, recv, args, _scope = _c_call_parts(self, n)
        if name in _CASTS:
            fnode = n.child_by_field_name("function")
            ta = fnode.child_by_field_name("arguments") if fnode is not None else None
            if ta is not None and _is_int_type(_t(ta, self.src).strip("<> ")):
                return "cast:int", [(a, "args") for a in args]
        if not name:
            return "", []
        return name, ([(recv, "recv")] if recv is not None else []) + [(a, "args") for a in args]
    if ty == "cast_expression":
        td = n.child_by_field_name("type")
        if td is not None and _is_int_type(_t(td, self.src)):
            return "cast:int", [(n.child_by_field_name("value"), "args")]
        return "", []
    if ty == "new_expression":
        tn = n.child_by_field_name("type")
        if tn is not None and n.child_by_field_name("arguments") is not None:
            return _t(tn, self.src).split("<")[0].split("::")[-1], [(a, "args") for a in _named(n.child_by_field_name("arguments"))]
    return "", []


_NON_DATA = frozenset(("stdin", "stdout", "stderr", "errno", "nullptr", "NULL", "true", "false", "this", "cout", "cerr", "endl"))
_SKIP_EXPR = frozenset(("sizeof_expression", "alignof_expression", "offsetof_expression", "type_descriptor", "primitive_type",
                        "sized_type_specifier", "struct_specifier", "namespace_identifier", "field_identifier",
                        "template_argument_list", "char_literal", "number_literal", "string_literal", "raw_string_literal",
                        "lambda_expression", "qualified_identifier", "comment", "statement_identifier", "enum_specifier",
                        "union_specifier", "class_specifier", "field_designator"))


def _c_expr(self: FileExtractor, n: Node, add, owner, stack) -> bool:
    """analyze_expr 의 C/C++ 처리. 처리했으면 True."""
    ty = n.type
    if ty in _SKIP_EXPR:
        return True                                   # sizeof(x) 는 상수, 타입/리터럴/범위 지정 이름은 데이터가 아님
    if ty == "identifier":
        if _t(n, self.src) in _NON_DATA:
            return True
        return False
    if ty == "field_expression":
        arg, fld = n.child_by_field_name("argument"), n.child_by_field_name("field")
        a0 = _strip(arg)
        if a0 is not None and fld is not None and a0.type == "this":
            add("this." + _t(fld, self.src), owner)
            return True
        if a0 is not None and fld is not None and a0.type == "identifier":
            if _t(a0, self.src) not in _NON_DATA:
                add(_t(a0, self.src) + "." + _t(fld, self.src), owner)
            return True
        if arg is not None:
            stack.append((arg, owner))
        return True
    return False


# ----------------------------------------------------------------------------- 함수 문맥 (추출 중에만 쓰는 정보)
def _ctx(self) -> dict | None:
    st = self.__dict__.get("_c_ctx")
    return st[-1] if st else None


def _conds(self, ctx: dict) -> list:
    """함수 안의 조건식 (시작 위치, 텍스트): if/while/for/do 의 조건, 삼항 조건, assert 류 인자"""
    cs = ctx.get("conds")
    if cs is None:
        cs = ctx["conds"] = []
        body = ctx["node"].child_by_field_name("body")
        for d in (_walk(body) if body is not None else ()):
            t = d.type
            if t in ("if_statement", "while_statement", "do_statement", "for_statement", "conditional_expression"):
                c = d.child_by_field_name("condition")
                if c is not None:
                    cs.append((c.start_byte, _t(c, self.src).replace("->", ".")[:400]))
            elif t == "call_expression":
                f = d.child_by_field_name("function")
                nm = _t(f, self.src) if f is not None and f.type == "identifier" else ""
                low = nm.lower()
                if "assert" in low or low.startswith(("bug_on", "g_return", "require", "check", "ensure", "verify")):
                    cs.append((d.start_byte, _t(d, self.src).replace("->", ".")[:400]))
    return cs


def _idents_of(self, n: Node | None) -> set:
    if n is None:
        return set()
    return {x for x in _IDENT.findall(_t(n, self.src)) if x not in ("sizeof", "strlen", "char", "int", "unsigned", "size_t")}


def _len_vars(self, names: set) -> set:
    """names 의 길이를 담은 변수: n = strlen(src) → n"""
    out = set()
    fn = self._fn_stack[-1] if self._fn_stack else None
    for var, lst in ((fn or {}).get("assigns") or {}).items():
        for a in lst:
            tx = a.get("text") or ""
            if ("strlen(" in tx or "strnlen(" in tx or "wcslen(" in tx or ".length()" in tx or ".size()" in tx) and \
                    names & set(a.get("idents") or []):
                out.add(var)
    return out


def _too_wide(ct: str, names: set, room) -> bool:
    """길이를 묻기는 하는데 담을 곳보다 크게 허락한다: char b[64]; if (strlen(s) >= 640) return"""
    who, _, rest = "".join(ct.split()).strip("()").removeprefix("strlen(").removeprefix("wcslen(").partition(")")
    op = rest[:2] if rest[1:2] == "=" else rest[:1]
    return isinstance(room, int) and room > 0 and who in names and op in (">", ">=", "<", "<=") and rest[len(op):].isdigit() and int(rest[len(op):]) + (op in (">", "<=")) > room


def _str_checked(self, src: Node, call: Node, room=None) -> bool:
    """복사 원본의 길이를 호출 전에 검사하는 조건이 보이는가. room: 담을 배열의 크기"""
    ctx = _ctx(self)
    if ctx is None:
        return False
    names = _idents_of(self, src)
    lv = _len_vars(self, names)
    for sb, ct in _conds(self, ctx):
        if sb >= call.start_byte:
            continue
        toks = set(_IDENT.findall(ct))
        if _too_wide(ct, names, room):
            continue
        if toks & lv and ("<" in ct or ">" in ct):
            return True
        if toks & names and ("strlen" in ct or "strnlen" in ct or "sizeof" in ct or "wcslen" in ct or ".length()" in ct or
                             ".size()" in ct):
            return True
    return False


_BOUNDED_READS = ("read(", "recv(", "recvfrom(", "fread(", "pread(", "SSL_read(", "BIO_read(", "readlink(")


def _size_checked(self, size: Node, call: Node, dest: str) -> bool:
    """크기 인자가 상한으로 묶여 있는가: sizeof(dest) 사용, MIN(..) 사용, 앞선 비교 조건, 상한이 있는 읽기의 반환값"""
    ctx = _ctx(self)
    st = _t(size, self.src)
    flat = st.replace(" ", "")
    if "sizeof(" + dest + ")" in flat or "sizeof" + dest in flat or "sizeof(*" + dest + ")" in flat or \
            "MIN(" in st or "min(" in st:
        return True
    names = _idents_of(self, size)
    fn = self._fn_stack[-1] if self._fn_stack else None
    assigns = (fn or {}).get("assigns") or {}
    for nm in names:
        texts = [(a.get("text") or "").strip() for a in assigns.get(nm, []) if (a.get("text") or "").strip()]
        if any("MIN(" in t or "min(" in t for t in texts):
            return True
        if texts and all(t.startswith(_BOUNDED_READS) and ("sizeof" in t or any(ch.isdigit() for ch in t)) for t in texts):
            return True                               # n = read(fd, tmp, sizeof(tmp)) → n 은 tmp 크기 이하
    if ctx is None:
        return False
    for sb, ct in _conds(self, ctx):
        if sb >= call.start_byte:
            continue
        if set(_IDENT.findall(ct)) & names and ("<" in ct or ">" in ct):
            return True
    return False


def _fixed_array(self, n: Node | None) -> str:
    """식이 이 함수에서 선언한 고정 크기 지역 배열의 이름이면 그 이름"""
    ctx = _ctx(self)
    n = _strip(n)
    if ctx is None or n is None or n.type != "identifier":
        return ""
    nm = _t(n, self.src)
    return nm if nm in ctx["arrays"] else ""


def _pseudo(self, node: Node, name: str, args: list, note: str = "") -> None:
    c = self.add_call(node, name, "", [a for a in args if a is not None])
    if c is not None and note:
        c["note"] = note[:160]


def _out_assign(self, target: Node | None, value: Node, line: int) -> None:
    """출력 인자에 호출 결과를 누적 대입: recv(fd, buf, ..) → buf / sscanf(s, "%d", &n) → n"""
    nm = _root_name(self, target)
    if not nm or nm in _NON_DATA:
        return
    self._acc_assign = True
    try:
        self.add_assign(nm, value, line)
    finally:
        self._acc_assign = False


# 출력 버퍼를 채우는 입력 함수: 이름 → 버퍼 인자 위치
_SRC_OUT = {"recv": 1, "recvfrom": 1, "recvmsg": 1, "read": 1, "pread": 1, "fread": 0, "fgets": 0, "gets": 0, "gets_s": 0,
            "fgetws": 0, "getdelim": 0, "ReadFile": 1, "InternetReadFile": 1, "SSL_read": 1, "BIO_read": 1, "readline": -1}
_SCANF = {"scanf": 0, "fscanf": 1, "sscanf": 1, "vscanf": 0, "wscanf": 0, "fwscanf": 1, "swscanf": 1, "scanf_s": 0,
          "fscanf_s": 1, "sscanf_s": 1, "__isoc99_scanf": 0, "__isoc99_sscanf": 1, "__isoc99_fscanf": 1}
# 복사 함수: 이름 → 대상 인자 위치
_COPY = {"strcpy": 0, "strncpy": 0, "strcat": 0, "strncat": 0, "stpcpy": 0, "stpncpy": 0, "strlcpy": 0, "strlcat": 0,
         "memcpy": 0, "memmove": 0, "mempcpy": 0, "wcscpy": 0, "wcsncpy": 0, "wcscat": 0, "wmemcpy": 0, "lstrcpy": 0,
         "lstrcpyA": 0, "lstrcpyW": 0, "lstrcat": 0, "lstrcatA": 0, "lstrcatW": 0, "CopyMemory": 0, "RtlCopyMemory": 0,
         "bcopy": 1, "sprintf": 0, "snprintf": 0, "vsprintf": 0, "vsnprintf": 0, "swprintf": 0, "wsprintf": 0, "wsprintfA": 0,
         "wsprintfW": 0, "_snprintf": 0, "g_snprintf": 0, "sprintf_s": 0, "strcpy_s": 0, "strcat_s": 0, "strncpy_s": 0,
         "memcpy_s": 0, "asprintf": 0, "vasprintf": 0, "g_strlcpy": 0, "g_strlcat": 0}
_STRCPY = frozenset(("strcpy", "strcat", "stpcpy", "wcscpy", "wcscat", "lstrcpy", "lstrcpyA", "lstrcpyW", "lstrcat", "lstrcatA",
                     "lstrcatW"))
_SPRINTF = frozenset(("sprintf", "wsprintf", "wsprintfA", "wsprintfW", "vsprintf"))
# 크기 인자를 받는 복사/읽기: 이름 → (대상 위치, 크기 위치들)
_SIZED = {"memcpy": (0, (2,)), "memmove": (0, (2,)), "mempcpy": (0, (2,)), "wmemcpy": (0, (2,)), "strncpy": (0, (2,)),
          "strncat": (0, (2,)), "stpncpy": (0, (2,)), "strlcpy": (0, (2,)), "strlcat": (0, (2,)), "memset": (0, (2,)),
          "bcopy": (1, (2,)), "read": (1, (2,)), "pread": (1, (2,)), "recv": (1, (2,)), "recvfrom": (1, (2,)),
          "fread": (0, (1, 2)), "fgets": (0, (1,)), "snprintf": (0, (1,)), "vsnprintf": (0, (1,)), "SSL_read": (1, (2,)),
          "BIO_read": (1, (2,)), "CopyMemory": (0, (2,)), "RtlCopyMemory": (0, (2,)), "ReadFile": (1, (2,)),
          "readlink": (1, (2,)), "getcwd": (0, (1,))}
# 형식 문자열 인자 위치
_FMT_IDX = {"printf": 0, "vprintf": 0, "wprintf": 0, "fprintf": 1, "vfprintf": 1, "fwprintf": 1, "dprintf": 1, "vdprintf": 1,
            "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2, "swprintf": 2, "asprintf": 1, "vasprintf": 1,
            "syslog": 1, "vsyslog": 1, "err": 1, "errx": 1, "verr": 1, "verrx": 1, "warn": 0, "warnx": 0, "vwarn": 0,
            "vwarnx": 0, "setproctitle": 0, "printk": 0, "_snprintf": 2, "g_print": 0, "g_printerr": 0, "g_snprintf": 2,
            "wsprintf": 1, "wsprintfA": 1, "wsprintfW": 1, "printf_s": 0, "fprintf_s": 1, "sprintf_s": 2}
_ALLOC = {"malloc": 0, "realloc": 1, "alloca": 0, "_alloca": 0, "__builtin_alloca": 0, "g_malloc": 0, "xmalloc": 0, "kmalloc": 0,
          "g_malloc0": 0, "av_malloc": 0, "emalloc": 0}
_FREE = frozenset(("free", "kfree", "g_free", "xfree", "efree", "av_free", "vfree", "kvfree", "cfree"))


_PRIV_DROP = frozenset(("setuid", "seteuid", "setreuid", "setresuid", "setgid", "setegid", "setregid", "setresgid", "setgroups",
                        "initgroups", "chroot"))


def _call_effects(self, node: Node, name: str, recv: Node | None, args: list, scope: str) -> None:
    line = node.start_point[0] + 1
    ctx = _ctx(self)
    plain = recv is None and not scope
    handled_out = False
    # ---- 입력 함수의 출력 버퍼
    if plain and name in _SRC_OUT:
        i = _SRC_OUT[name]
        if 0 <= i < len(args):
            _out_assign(self, args[i], node, line)
            handled_out = True
    elif name == "getline" and args:
        a0 = _strip(args[0])
        i = 0 if (a0 is not None and a0.type == "pointer_expression") or len(args) == 3 else 1
        if i < len(args):
            _out_assign(self, args[i], node, line)
            handled_out = True
    elif plain and name in _SCANF:
        fi = _SCANF[name]
        for a in args[fi + 1:]:
            _out_assign(self, a, node, line)
        handled_out = True
        fmt = _lit_text(self, args[fi]) if fi < len(args) else None
        if fmt is not None and ctx is not None:
            ai = fi + 1
            for c, width, _prec, _stars, wstar, alloc in _fmt_convs(fmt):
                if wstar:
                    continue                          # %*s: 버리는 입력 (인자 없음)
                if c in "s[" and not width and not alloc:
                    tgt = args[ai] if ai < len(args) else None
                    if fi == 0 or name in ("fscanf", "fwscanf", "fscanf_s", "__isoc99_fscanf"):
                        _pseudo(self, node, "!scanf-unbounded", [node])           # 입력 자체가 출처 (stdin/파일)
                    elif _fixed_array(self, tgt):
                        _pseudo(self, node, "!scanf-unbounded", [args[0]])        # sscanf: 원본 문자열을 추적
                    break
                ai += 1
    # ---- 복사 함수: 대상에 누적 대입
    if plain and name in _COPY and not handled_out:
        i = _COPY[name]
        if i < len(args):
            _out_assign(self, args[i], node, line)
            handled_out = True
    # ---- 그 밖의 호출: &x 로 넘긴 지역 변수는 그 호출이 채운다
    if not handled_out:
        for a in args:
            a0 = _strip(a)
            if a0 is not None and a0.type == "pointer_expression" and _t(a0, self.src).startswith("&"):
                _out_assign(self, a0, node, line)
    if ctx is None or not plain:
        return
    # ---- 권한을 내리는 호출의 결과를 버림: 실패해도 높은 권한으로 계속 돈다 (CWE-252/273, cwe_checker 의 반환값 확인 목록 중 권한 계열)
    if name in _PRIV_DROP and node.parent is not None and node.parent.type == "expression_statement":
        _pseudo(self, node, "!priv-unchecked", [node], name)
    # ---- 메모리 안전성 (확인된 문맥만 가상 호출로)
    if name == "gets" and args:
        _pseudo(self, node, "!gets", [node])
    if name in _STRCPY and len(args) >= 2:
        dst = _fixed_array(self, args[0])
        if dst and not _literalish(self, args[1]) and not _str_checked(self, args[1], node, ctx["arrays"].get(dst)):
            s0 = _fixed_array(self, args[1])
            a, b = ctx["arrays"].get(s0), ctx["arrays"].get(dst)
            if not (s0 and a is not None and b is not None and a <= b and name in ("strcpy", "stpcpy", "wcscpy")):
                _pseudo(self, node, "!strcpy-fixed", [args[1]], f"대상 {dst}[{ctx['sizes'].get(dst, '')}]")
    if name in _SPRINTF and len(args) >= 2:
        dst = _fixed_array(self, args[0])
        fmt = _lit_text(self, args[1])
        if dst and name == "vsprintf":
            if fmt is None and not _literalish(self, args[1]):
                _pseudo(self, node, "!sprintf-fixed", [args[1]], f"대상 {dst}[{ctx['sizes'].get(dst, '')}]")
        elif dst and fmt is not None:
            ai, srcs = 2, []
            for c, _width, prec, stars, _wstar, _alloc in _fmt_convs(fmt):
                ai += stars
                if c == "m":
                    continue
                if c == "s" and not prec and ai < len(args) and not _literalish(self, args[ai]) and \
                        not _str_checked(self, args[ai], node):
                    srcs.append(args[ai])
                ai += 1
            if srcs:
                _pseudo(self, node, "!sprintf-fixed", srcs, f"대상 {dst}[{ctx['sizes'].get(dst, '')}]")
    if name in _SIZED:
        di, sis = _SIZED[name]
        dst = _fixed_array(self, args[di]) if di < len(args) else ""
        if dst:
            nonlit = [args[i] for i in sis if i < len(args) and not self.analyze_expr(args[i])["literal"]]
            bad = [a for a in nonlit if not _size_checked(self, a, node, dst)]
            if bad and len(bad) == len(nonlit):
                _pseudo(self, node, "!memcpy-fixed", bad, f"대상 {dst}[{ctx['sizes'].get(dst, '')}]")
    if name in _ALLOC and _ALLOC[name] < len(args):
        a0 = _strip(args[_ALLOC[name]])
        if a0 is not None and a0.type == "binary_expression" and _t(a0.child_by_field_name("operator"), self.src) == "*":
            l, r = a0.child_by_field_name("left"), a0.child_by_field_name("right")
            if l is not None and r is not None and not self.analyze_expr(l)["literal"] and not self.analyze_expr(r)["literal"]:
                names = _idents_of(self, a0)
                checked = False
                for sb, ct in _conds(self, ctx):
                    if sb < node.start_byte and set(_IDENT.findall(ct)) & names and \
                            ("<" in ct or ">" in ct or "/" in ct or "MAX" in ct or "overflow" in ct):
                        checked = True
                        break
                if not checked:
                    _pseudo(self, node, "!alloc-mul", [a0])
    # ---- 문자열 길이 × sizeof(넓은 문자) 를 넘침 검사 없이 할당 크기로 (할당 래퍼·매크로 포함, CWE-190)
    low = name.lower()
    if "alloc" in low and "free" not in low and "calloc" not in low and             (self._fn_stack[-1].get("name") if self._fn_stack else "") not in ("main", "wmain", "_tmain", "tmain"):
        fn = self._fn_stack[-1] if self._fn_stack else {}
        assigns = fn.get("assigns") or {}
        for a in args:
            a0 = _strip(a)
            if a0 is None or a0.type != "binary_expression" or _t(a0.child_by_field_name("operator"), self.src) != "*":
                continue
            tx = _t(a0, self.src)
            if "sizeof" not in tx or "sizeof(char)" in tx.replace(" ", ""):
                continue
            names = _idents_of(self, a0)
            lenv = "len(" in tx or any("len(" in (x.get("text") or "") for nm in names for x in assigns.get(nm, []))
            if not lenv:
                continue
            checked = False
            for sb, ct in _conds(self, ctx):
                if sb < node.start_byte and set(_IDENT.findall(ct)) & names and                         ("/" in ct or "MAX" in ct or "overflow" in ct or "<" in ct or ">" in ct):
                    checked = True
                    break
            if not checked:
                _pseudo(self, node, "!alloc-len-mul", [a0])
            break
    # ---- 형식 문자열
    fi = _FMT_IDX.get(name)
    if fi is not None and fi < len(args) and not _literalish(self, args[fi]):
        f0 = _strip(args[fi])
        fn = self._fn_stack[-1] if self._fn_stack else {}
        froot = _t(f0, self.src) if f0 is not None and f0.type == "identifier" else ""
        if f0 is not None and f0.type == "call_expression" and not _args_of_call(f0):
            fo = f0.child_by_field_name("function")   # fmt.c_str() / fmt.data()
            if fo is not None and fo.type == "field_expression" and \
                    _t(fo.child_by_field_name("field"), self.src) in ("c_str", "data"):
                o = _strip(fo.child_by_field_name("argument"))
                froot = _t(o, self.src) if o is not None and o.type == "identifier" else ""
        wrapper = (ctx["variadic"] or ctx["valist"]) and froot and froot in (fn.get("params") or [])
        if not wrapper:                               # 가변 인자 래퍼가 받은 형식을 그대로 넘기는 것은 호출부에서 본다
            _pseudo(self, node, "!format", [args[fi]])


def _args_of_call(call: Node) -> list:
    a = call.child_by_field_name("arguments")
    return list(a.named_children) if a is not None else []


# ----------------------------------------------------------------------------- 해제 후 사용 / 이중 해제 (같은 블록, 직선 흐름)
def _freed(self, st: Node) -> str:
    if st.type != "expression_statement" or not st.named_children:
        return ""
    e = st.named_children[0]
    if e.type == "call_expression":
        name, recv, args, scope = _c_call_parts(self, e)
        if name in _FREE and recv is None and not scope and len(args) == 1 and args[0].type == "identifier":
            return _t(args[0], self.src)
    elif e.type == "delete_expression":
        k = [c for c in e.named_children if c.type == "identifier"]
        if len(k) == 1 and len(e.named_children) == 1:
            return _t(k[0], self.src)
    return ""


def _first_use(self, st: Node, p: str):
    """문장 안에서 p 의 첫 사건: ('reassign'|'addr'|'free'|'deref', 노드) 또는 None. sizeof 안은 건너뛴다."""
    stack = [st]
    while stack:
        d = stack.pop()
        if d.type in ("sizeof_expression", "decltype"):
            continue
        if d.type == "lambda_expression":
            if p in _IDENT.findall(_t(d, self.src)):
                return "reassign", d                  # 람다가 잡아 쓰는 경우는 판단하지 않는다
            continue
        if d.type == "identifier" and _t(d, self.src) == p:
            ev = _use_kind(self, d)
            if ev:
                return ev, d
        stack.extend(reversed(d.children))
    return None


def _use_kind(self, d: Node) -> str:
    par = d.parent
    if par is None:
        return ""
    pt = par.type
    if pt == "assignment_expression" and par.child_by_field_name("left") == d:
        return "reassign"
    if pt in ("init_declarator", "declaration", "pointer_declarator", "array_declarator", "parameter_declaration",
              "reference_declarator"):
        return "reassign"
    if pt == "pointer_expression":
        return "addr" if _t(par, self.src).startswith("&") else "deref"
    if pt == "field_expression" and par.child_by_field_name("argument") == d:
        return "deref" if "->" in _t(par, self.src)[len(_t(d, self.src)):len(_t(d, self.src)) + 4] else ""
    if pt == "subscript_expression" and par.child_by_field_name("argument") == d:
        return "deref"
    if pt == "delete_expression":
        return "free"
    if pt == "argument_list" and par.parent is not None and par.parent.type == "call_expression":
        name, recv, _args, scope = _c_call_parts(self, par.parent)
        if name in _FREE and recv is None and not scope:
            return "free"
        if name in ("realloc", "g_realloc", "krealloc"):
            return "reassign"
    return ""


def _uaf_scan(self, block: Node) -> None:
    if not self._fn_stack or self._fn_stack[-1].get("kind") == "file":
        return
    stmts = [c for c in block.named_children if c.type != "comment"]
    for i, st in enumerate(stmts):
        p = _freed(self, st)
        if not p:
            continue
        for st2 in stmts[i + 1:]:
            if st2.type in ("goto_statement", "break_statement", "continue_statement", "labeled_statement", "case_statement") or \
                    st2.type.startswith("preproc"):
                break
            ev = _first_use(self, st2, p)
            if ev is not None:
                kind, d = ev
                if kind == "free":
                    _pseudo(self, d, "!double-free", [d], f"{p}: {st.start_point[0] + 1}행에서 해제 → {d.start_point[0] + 1}행에서 다시 해제")
                elif kind == "deref":
                    _pseudo(self, d, "!use-after-free", [d], f"{p}: {st.start_point[0] + 1}행에서 해제 → {d.start_point[0] + 1}행에서 사용")
                break
            if st2.type == "return_statement":
                break


# ----------------------------------------------------------------------------- 검증 조건 (경로)
_G_DOTDOT = re.compile(r"strstr\(\s*([A-Za-z_]\w*)\s*,\s*\"\.\.")
_G_PREFIX = re.compile(r"(?:strncmp|memcmp|strncasecmp)\(\s*([A-Za-z_]\w*)\s*,")


def _no_slash(x: str) -> str:
    """strchr(name, '/') != NULL · strpbrk(name, "/:") → name"""
    call, _, args = x.lstrip("(").partition("(")
    who, _, what = args.partition(",")
    for w in ("!=NULL", "!=nullptr", "!=0"):
        what = what.replace(w, "")
    what = what.rstrip(")")
    return who if who.isidentifier() and (call == "strchr" and what == "'/'" or call == "strpbrk" and "/" in what and what[:1] == what[-1:] == '"') else ""



def _loop_le_sizeof(self, node: Node) -> None:
    """for (i = 0; i <= sizeof(buf); i++) — buf 가 이 함수의 고정 크기 배열이면 마지막 바퀴에서 한 칸 넘는다 (바이트 배열 기준).
    Shellphish 의 invalid-sizeof-comparisons 규칙에서 '반복문 조건 + 지역 고정 배열' 인 경우만 가져왔다 (n <= sizeof(buf) 길이 검사는 정상)."""
    cond = _strip(node.child_by_field_name("condition"))
    if cond is None or cond.type != "binary_expression" or _ctx(self) is None:
        return
    op = cond.child_by_field_name("operator")
    right = _strip(cond.child_by_field_name("right"))
    if op is None or _t(op, self.src) != "<=" or right is None or right.type != "sizeof_expression":
        return
    inner = _strip(right.child_by_field_name("value"))
    if inner is not None and _fixed_array(self, inner):
        _pseudo(self, node, "!loop-le-sizeof", [], _t(cond, self.src)[:80])


def _c_guard(self, node: Node) -> None:
    """if (strstr(p, "..")) return …  /  if (strncmp(real, BASE, n) != 0) return …  → p, real 은 경로 검증을 거친 값"""
    if not self._fn_stack:
        return
    cond = node.child_by_field_name("condition")
    body = node.child_by_field_name("consequence")
    if cond is None or body is None:
        return
    ct, bt = _t(cond, self.src)[:300], _t(body, self.src)[:400]
    if not (self._GUARD_EXIT.search(bt) or "goto " in bt):
        return
    line = node.start_point[0] + 1
    flat = ct.replace(" ", "")
    m = _G_DOTDOT.search(ct)
    if m and not flat.startswith(("(!", "!")) and "==NULL" not in flat and "==0" not in flat and "==nullptr" not in flat:
        self._fn_stack[-1].setdefault("guards", []).append({"var": m.group(1), "line": line, "kind": "path", "text": ct[:120]})
    m = _G_PREFIX.search(ct)
    if m and "==0" not in flat and not flat.startswith(("(!", "!")):
        self._fn_stack[-1].setdefault("guards", []).append({"var": m.group(1), "line": line, "kind": "path", "text": ct[:120]})
    for x in "".join(ct.split()).split("||") if "'/'" in flat and "&&" not in flat or "strpbrk" in flat and "&&" not in flat else ():          # if (strcmp(name, "..") == 0 || strchr(name, '/')) die(…)
        if nm := _no_slash(x):
            of = [a.get("text") or "" for a in (self._fn_stack[-1].get("assigns") or {}).get(nm, ())]          # name = path + len: 덧붙인 조각을 가리킨다
            base = _IDENT.match(of[0]) if len(of) == 1 and "+" in of[0] else None
            for v in (nm, *([base.group(0)] if base else ())):
                self._fn_stack[-1].setdefault("guards", []).append({"var": v, "line": line, "kind": "path", "text": ct[:120]})


# ----------------------------------------------------------------------------- 방문
_VPRINTF = ("vprintf", "vfprintf", "vsprintf", "vsnprintf", "vasprintf", "vsyslog", "vdprintf", "vwprintf", "vswprintf",
            "_vsnprintf", "vfwprintf", "g_strdup_vprintf", "g_vsnprintf", "FormatMessage")


def _fmt_like(fname: str, pname: str) -> bool:
    """가변 인자 함수의 마지막 고정 인자가 printf 식 형식인가: 인자 이름이 fmt/format 이거나 함수 이름에 printf 가 든다.
    (키·값 쌍을 받는 가변 인자 함수 expand(str, "k", v, NULL) 와 구분한다)"""
    p = pname.lower()
    return "fmt" in p or "format" in p or "printf" in fname.lower()


def _knr_types(self, node: Node, params: list, ptypes: dict) -> None:
    """옛 방식 정의의 매개변수 선언 (char *a; int b;) 에서 자료형을 채운다"""
    for d in node.children:
        if d.type != "declaration":
            continue
        tt = _t(d.child_by_field_name("type"), self.src)
        for x in d.children_by_field_name("declarator"):
            nm, indirect, arr, func = _unwrap_decl(x)
            if nm is not None and _t(nm, self.src) in params:
                ptypes[_t(nm, self.src)] = _c_type(tt, indirect or arr is not None or func is not None)


def _c_function(self, node: Node, name: str, plist: Node | None, kind: str, cls: dict | None, body: Node | None = None):
    params, ptypes, variadic, valist = _c_params(self, plist, knr=body is not None)
    if params and not ptypes:
        _knr_types(self, node, params, ptypes)
    if cls is not None:
        self._cls_stack.append(cls)
    fn = self.new_function(name, node, params, kind=kind, param_types=ptypes)
    ctx_node = node
    if body is not None:
        fn["end_line"] = body.end_point[0] + 1
        ctx_node = body
    else:
        body = node.child_by_field_name("body")
    fn["has_body"] = body is not None
    if variadic and params and ptypes.get(params[-1]) in ("char*", "wchar_t*", "gchar*", "TCHAR*", "WCHAR*") and             (_fmt_like(name, params[-1]) or
             (body is not None and any(v in _t(body, self.src) for v in _VPRINTF))):    # 본문이 v*printf 로 넘김
        fn["fmt_idx"] = len(params) - 1               # f(.., const char *fmt, ...): 형식 인자 위치
    if variadic or valist:
        fn["variadic"] = True
    if body is not None:
        self._fn_stack.append(fn)
        st = self.__dict__.setdefault("_c_ctx", [])
        st.append({"node": ctx_node, "arrays": {}, "sizes": {}, "variadic": variadic, "valist": valist})
        try:
            for ch in node.children:
                if ch.type == "field_initializer_list":           # K(int a) : m(a) {}
                    for fi in _named(ch):
                        k = _named(fi)
                        if fi.type == "field_initializer" and len(k) >= 2:
                            vals = _named(k[1])
                            if vals:
                                self.add_assign("this." + _t(k[0], self.src), vals[0], fi.start_point[0] + 1)
                    self.visit_children(ch, self.visit_c)
            _uaf_scan(self, body)
            self.visit_children(body, self.visit_c)
        finally:
            st.pop()
            self._fn_stack.pop()
    if cls is not None:
        self._cls_stack.pop()
    return fn


_STREAMS = ("ifstream", "ofstream", "fstream")


def _c_declaration(self, node: Node) -> None:
    ctx = _ctx(self)
    in_fn = bool(self._fn_stack) and self._fn_stack[-1].get("kind") != "file" and ctx is not None
    ty = node.child_by_field_name("type")
    tt = _t(ty, self.src)
    if "va_list" in tt and ctx is not None:
        ctx["valist"] = True
    line = node.start_point[0] + 1
    for d in node.children_by_field_name("declarator"):
        inner = d.child_by_field_name("declarator") if d.type == "init_declarator" else d
        val = d.child_by_field_name("value") if d.type == "init_declarator" else None
        nm, indirect, arr, func = _unwrap_decl(inner)
        if nm is not None and nm.type == "identifier" and func is not None and val is None and not in_fn and self._fn_stack:
            ps, pt, variadic, _vl = _c_params(self, func.child_by_field_name("parameters"))
            if variadic and ps and pt.get(ps[-1]) in ("char*", "wchar_t*", "gchar*", "TCHAR*", "WCHAR*") and                     _fmt_like(_t(nm, self.src), ps[-1]):
                self._fn_stack[0].setdefault("c_protos", {})[_t(nm, self.src)] = len(ps) - 1    # 원형의 형식 인자 위치
        if nm is None or nm.type != "identifier" or (func is not None and val is None):
            continue                                  # 함수 원형
        if not in_fn:
            continue
        name = _t(nm, self.src)
        vtype = _c_type(tt, indirect or arr is not None)
        if arr is not None:
            size = arr.child_by_field_name("size")
            if size is not None and inner.type == "array_declarator" and inner.child_by_field_name("declarator") == nm:
                if self.analyze_expr(size)["literal"]:
                    st = _t(size, self.src).strip()
                    ctx["arrays"][name] = int(st) if st.isdigit() else None
                    ctx["sizes"][name] = st[:40]
                elif val is None:
                    _pseudo(self, node, "!vla", [size], f"{name}[{_t(size, self.src)[:40]}]")
        if val is not None and val.type == "argument_list":
            vals = _named(val)
            if tt.split("::")[-1].strip() in _STREAMS and vals:
                self.add_call(d, tt.split("::")[-1].strip(), "new", vals, kind="new")
            val = vals[0] if vals else None
        self.add_assign(name, val, line, vtype if vtype[:1].isupper() else "")


def _knr_definition(self, node: Node) -> bool:
    """전처리 블록 안의 옛 방식 정의는 '선언 + 뒤따르는 블록'으로 읽힌다:  static FILE *f(cmd) char *cmd; { … }
    파일 범위에서 자료형 없는 매개변수를 가진 함수 선언 바로 뒤에 블록이 오면 함수 정의로 묶는다."""
    if not self._fn_stack or self._fn_stack[-1].get("kind") != "file" or self._cls_stack:
        return False
    body = node.next_named_sibling
    while body is not None and body.type == "comment":
        body = body.next_named_sibling
    if body is None or body.type != "compound_statement":
        return False
    ds = node.children_by_field_name("declarator")
    if len(ds) != 1:
        return False
    nm, _ind, _arr, func = _unwrap_decl(ds[0])
    if nm is None or nm.type != "identifier" or func is None:
        return False
    plist = func.child_by_field_name("parameters")
    ps = [p for p in (plist.children if plist is not None else []) if p.is_named and p.type != "comment"]
    if not ps or any(p.type != "parameter_declaration" or p.child_by_field_name("declarator") is not None for p in ps):
        return False
    self.__dict__.setdefault("_knr_bodies", set()).add((body.start_byte, body.end_byte))
    _c_function(self, node, _t(nm, self.src)[:80], plist, "function", None, body=body)
    return True


def visit_c(self: FileExtractor, node: Node):
    ty = node.type
    if ty == "function_definition":
        nm, _ind, _arr, func = _unwrap_decl(node.child_by_field_name("declarator"))
        if nm is None or func is None:
            self.visit_children(node, self.visit_c)
            return
        cls = self._cls_stack[-1] if self._cls_stack else None
        name = _t(nm, self.src)
        if nm.type == "qualified_identifier":                     # int K::g(int a) { … }
            parts = [p.strip() for p in name.split("::") if p.strip()]
            name = parts[-1] if parts else name
            if len(parts) >= 2:
                cls = _c_class(self, parts[-2].split("<")[0], node)
        name = name.split("<")[0].strip() or "<anon>"
        in_cls_body = bool(self._cls_stack) and nm.type != "qualified_identifier"
        fn_cls = cls if (nm.type == "qualified_identifier" and cls is not None) else None
        _c_function(self, node, name[:80], func.child_by_field_name("parameters"),
                    "method" if (in_cls_body or fn_cls is not None) else "function", fn_cls)
        return
    if ty == "lambda_expression":
        dec = node.child_by_field_name("declarator")
        fnode = node
        params, ptypes, _v, _va = _c_params(self, dec.child_by_field_name("parameters") if dec is not None else None)
        fn = self.new_function("<anon>", fnode, params, kind="anon", param_types=ptypes)
        body = node.child_by_field_name("body")
        if body is not None:
            self._fn_stack.append(fn)
            st = self.__dict__.setdefault("_c_ctx", [])
            st.append({"node": node, "arrays": {}, "sizes": {}, "variadic": False, "valist": False})
            try:
                if body.type == "compound_statement":
                    _uaf_scan(self, body)
                self.visit_children(body, self.visit_c)
            finally:
                st.pop()
                self._fn_stack.pop()
        return
    if ty in ("class_specifier", "struct_specifier", "union_specifier"):
        body = node.child_by_field_name("body")
        nmn = node.child_by_field_name("name")
        if body is None:
            return
        if nmn is None or (self._fn_stack and self._fn_stack[-1].get("kind") != "file"):
            self.visit_children(body, self.visit_c)
            return
        cls = _c_class(self, _t(nmn, self.src).split("<")[0].split("::")[-1], node)
        cls["line"] = node.start_point[0] + 1
        for b in node.children:
            if b.type == "base_class_clause":
                cls["bases"] += [_t(x, self.src).split("<")[0].split("::")[-1] for x in _named(b)
                                 if x.type in ("type_identifier", "qualified_identifier", "template_type")]
        for fd in _named(body):
            if fd.type == "field_declaration":
                ft = fd.child_by_field_name("type")
                for d in fd.children_by_field_name("declarator"):
                    fnm, ind, arr, func = _unwrap_decl(d)
                    if fnm is not None and func is None:
                        cls["fields"][_t(fnm, self.src)] = _c_type(_t(ft, self.src), ind or arr is not None)
        self._cls_stack.append(cls)
        try:
            self.visit_children(body, self.visit_c)
        finally:
            self._cls_stack.pop()
        return
    if ty in ("preproc_def", "preproc_function_def", "preproc_include", "comment"):
        return
    if ty == "declaration":
        if _knr_definition(self, node):
            return
        _c_declaration(self, node)
        self.visit_children(node, self.visit_c)
        return
    if ty == "compound_statement" and (node.start_byte, node.end_byte) in self.__dict__.get("_knr_bodies", ()):
        return                                        # 바로 앞 선언과 묶어 함수로 이미 처리했다
    if ty == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        l0 = _strip(left)
        tgt = _root_name(self, left)
        if tgt and l0 is not None:
            direct = l0.type in ("identifier", "field_expression")
            if direct:
                self.add_assign(tgt, right, node.start_point[0] + 1)
            else:                                     # *p = v / buf[i] = c → 그 버퍼에 누적
                self._acc_assign = True
                try:
                    self.add_assign(tgt, right, node.start_point[0] + 1)
                finally:
                    self._acc_assign = False
        self.visit_children(node, self.visit_c)
        return
    if ty == "binary_expression" and node.parent is not None and node.parent.type == "expression_statement":
        op = _t(node.child_by_field_name("operator"), self.src)
        if op in ("<<", ">>"):
            # ss << "ls " << dir;  → ss 에 누적 / std::cin >> name; → name 에 입력
            chain, cur, hops = [], node, 0
            while cur is not None and cur.type == "binary_expression" and hops < 40 and \
                    _t(cur.child_by_field_name("operator"), self.src) == op:
                hops += 1
                chain.append(cur.child_by_field_name("right"))
                cur = cur.child_by_field_name("left")
            base = _t(cur, self.src).strip() if cur is not None else ""
            if op == "<<" and cur is not None and cur.type == "identifier" and base not in _NON_DATA and \
                    self._fn_stack and self._fn_stack[-1].get("kind") != "file":
                self._acc_assign = True
                try:
                    for r in chain:
                        self.add_assign(base, r, node.start_point[0] + 1)
                finally:
                    self._acc_assign = False
            elif op == ">>" and base.split("::")[-1] == "cin":
                for r in chain:
                    _out_assign(self, r, node, node.start_point[0] + 1)
        self.visit_children(node, self.visit_c)
        return
    if ty == "call_expression":
        name, recv, args, scope = _c_call_parts(self, node)
        if name:
            rtxt = _t(recv, self.src) if recv is not None else scope
            c = self.add_call(node, name, rtxt, args)
            if c is not None and recv is None and not scope and node.parent is not None:
                # 반환값을 쓰는지 버리는지 (다수결 일탈 검사용). (void)f() 는 일부러 버린 것이라 '씀'으로 센다
                c["ruse"] = "drop" if node.parent.type == "expression_statement" else "use"
            if self._fn_stack and self._fn_stack[-1].get("kind") != "file":
                _call_effects(self, node, name, recv, args, scope)
        self.visit_children(node, self.visit_c)
        return
    if ty == "new_expression":
        tn = node.child_by_field_name("type")
        al = node.child_by_field_name("arguments")
        if tn is not None and al is not None:
            self.add_call(node, _t(tn, self.src).split("<")[0].split("::")[-1], "new", _named(al), kind="new")
        self.visit_children(node, self.visit_c)
        return
    if ty == "compound_statement":
        _uaf_scan(self, node)
    elif ty == "if_statement":
        _c_guard(self, node)
    elif ty == "for_statement":
        _loop_le_sizeof(self, node)
    elif ty == "case_statement":                      # case 마다 다른 실행 영역
        self._ctl.append(node.start_byte)
        try:
            self.visit_children(node, self.visit_c)
        finally:
            self._ctl.pop()
        return
    self.visit_children(node, self.visit_c)


# 외부 입력: 명령행·환경·네트워크/파일 읽기·임베디드 웹 서버 요청 접근자
# (ReDoS 분석기가 한 번에 볼 수 있는 크기로 나눠 둔다 — 조각마다 SAFE 를 확인하고 최상위 | 로 잇는다)
C_SRC_PARTS = (
    r"\bargv\b|\benvp\b|\benviron\b|\boptarg\b|\b(?:secure_)?getenv\s*\(|\bcin\s*>>",
    r"\b(?:recv|recvfrom|recvmsg|read|pread|fread|fgets|gets|getline|getdelim)\s*\(",
    r"\b(?:fgetc|getchar|getc|scanf|fscanf|readline|ReadFile|InternetReadFile|SSL_read|BIO_read)\s*\(",
    r"\b(?:GetCommandLine[AW]?|GetEnvironmentVariable[AW]?|mg_http_get_var|mg_get_http_var|mg_http_get_header)\s*\(",
    r"\b(?:evhttp_request_get_uri|evhttp_request_get_input_buffer|evhttp_find_header|MHD_lookup_connection_value)\s*\(",
    r"\b(?:FCGX_GetParam|FCGX_GetStr|apr_table_get|ap_get_client_block)\s*\(",
)
_C_SRC = "|".join(C_SRC_PARTS)

_CPP_HINT = re.compile(r"\bclass\s+\w+\s*[:{]|\bnamespace\s+\w+|\btemplate\s*<|\bstd::|\bpublic:|\bprivate:|\bvirtual\s")


def header_lang(src: bytes) -> str:
    """.h 파일이 C++ 문법을 쓰는지 (앞부분만 본다)"""
    return "cpp" if _CPP_HINT.search(src[:60_000].decode("utf-8", errors="replace")) else "c"


def register():
    from . import extract as E
    import tree_sitter_c
    import tree_sitter_cpp
    from tree_sitter import Language
    E._LANGS["c"] = Language(tree_sitter_c.language())
    E._LANGS["cpp"] = Language(tree_sitter_cpp.language())
    E.EXT_TO_LANG.update({".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
                          ".hxx": "cpp", ".c++": "cpp"})
    E.SOURCE_PATTERNS["c"] = re.compile(_C_SRC)
    FileExtractor.visit_c = visit_c
    prev_name = getattr(FileExtractor, "_call_name_more", None)
    prev_expr = getattr(FileExtractor, "_expr_more", None)

    def _call_name_more(self, n):
        if self.family == "c":
            return _c_call_name(self, n)
        return prev_name(self, n) if prev_name is not None else ("", [])

    def _expr_more(self, n, add, owner, stack):
        if self.family == "c":
            return _c_expr(self, n, add, owner, stack)
        return prev_expr(self, n, add, owner, stack) if prev_expr is not None else False

    FileExtractor._call_name_more = _call_name_more
    FileExtractor._expr_more = _expr_more


def _register_if_needed():
    """이 모듈을 extract 보다 먼저 import 하면 extract 쪽 등록이 순환 import 로 건너뛰어진다 → 여기서 등록한다."""
    from . import extract as E
    if "c" not in E._LANGS:
        try:
            register()
        except ImportError:  # pragma: no cover - 문법 휠 없음
            pass


_register_if_needed()
