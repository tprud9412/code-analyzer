"""파일과 클래스에 적어 둔 상수의 값을 읽는다.

  const OPEN = ['/login', '/docs'];                    (다른 파일에서 가져온 것도)
  private static final String[] OPEN = { "/login" };   SecurityConst.OPEN
  OPEN = ("/login", "/docs")                           settings.LOGIN_EXEMPT_URLS

나중에 다시 담거나 무엇이 들었는지 모르는 것은 모른다고 답한다. 틀린 값을 아는 척하면 막힌 기능을 열린 것으로 보게 된다."""
from __future__ import annotations

import re

from .anon import _ASSIGN, _CALL, _CLASS, _DEFINE, _INDEX, _LAMBDA, _MEMBER, _NAME, BLANK, NO, YES, Run, Shape
from .address import Lit, Rx
from .asked import Asked
from .filled import Filled
from .imported import JS, family

_FIELDS = {"field_definition", "public_field_definition", "const_element", "property_element", "const_spec", "enum_constant"} | _ASSIGN
_GROWS = frozenset(("push", "add", "append", "put", "set", "addall", "putall", "extend", "insert", "unshift", "update", "addrange", "tryadd", "concat!", "<<"))
_SHRINKS = frozenset(("remove", "delete", "clear", "pop", "shift", "splice", "removeall", "removeif", "discard"))
_BARE_IS_NEW = ("python", "php", "ruby")                     # 함수 안에서 x = … 이라고 적으면 새 이름인 언어
_FIXED = ("final", "const", "readonly", "val")


def _last(n, src: bytes) -> str:
    """this.open · self.open · static::$open · OPEN → 이름의 끝"""
    s = src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else ""
    return s.replace("->", ".").replace("::", ".").split("[")[0].split(":")[0].split(".")[-1].strip().lstrip("$@")


class Consts:
    def __init__(self, box):
        self.box, self.g, self.files, self.vals, self.deep = box, box.g, {}, {}, 0
        self.filled = Filled(box.g, box.sv)                  # 설정 파일이 채워 주는 필드
        self.asked = Asked(self)                             # 이름으로 묻는 설정

    # ------------------------------------------------------------ 한 파일
    def scan(self, repo: str, file: str, lang: str) -> dict:
        """(클래스, 이름) → (값을 적은 마디, 늘 같은 값인가, 더 들어갈 수 있는가). 바뀌는 것은 들어 있지 않다"""
        k = (repo, file)
        if k not in self.files:
            self.files[k] = {}
            got = self.box._tree(repo, file, lang)
            if got is not None:
                self.files[k] = self._read(got[0].root_node, got[1], lang)
        return self.files[k]

    def _read(self, root, src: bytes, lang: str) -> dict:
        out, dirty, more, stack = {}, set(), set(), [(root, "", "")]
        while stack:
            n, cls, fn = stack.pop()
            t = n.type
            if t in _CLASS:
                cls = _last(n.child_by_field_name("name"), src) or cls if t != "companion_object" else cls
            if t in _FIELDS:
                left = n.child_by_field_name("name") or n.child_by_field_name("left") or n.child_by_field_name("property") or next((c for c in n.named_children if c.type in ("variable_declaration", *_NAME)), None)
                right = n.child_by_field_name("value") or n.child_by_field_name("right") or n.child_by_field_name("default_value") or (n.named_children[-1] if n.named_child_count > 1 else None)
                name = _last(left, src)
                if left is not None and left.type in _INDEX:             # open["/x"] = true
                    more.add(name)
                elif not name or right is None or right == left or right.type.endswith("_type"):
                    pass
                elif fn:
                    new = t in ("variable_declarator", "var_spec", "const_spec", "short_var_declaration", "property_declaration") or left.type in _NAME and lang in _BARE_IS_NEW and left.type not in ("constant", "instance_variable")
                    if not new and (fn in ("constructor", "__init__", "__construct", "initialize", "init", "afterPropertiesSet", cls)) and (cls, name) not in out and name not in dirty:
                        out[(cls, name)] = (right, False)
                    elif not new:
                        dirty.add(name)
                elif (cls, name) in out:
                    dirty.add(name)
                else:
                    up, head = n, ""
                    while up.parent is not None and up.parent.type.endswith(("declaration", "definition")) and up.parent.type not in _CLASS:
                        up = up.parent
                    head = src[up.start_byte:left.start_byte].decode("utf-8", "replace")
                    out[(cls, name)] = (right.named_children[0] if right.type == "expression_list" and right.named_child_count == 1 else right,
                                        t == "const_spec" or t == "const_element" or any(w in _FIXED for w in head.split()) or lang in ("python", "ruby") and name.isupper())
            elif t in _CALL:
                f = n.child_by_field_name("function") or n
                recv, last = f.child_by_field_name("object") or f.child_by_field_name("receiver"), f.child_by_field_name("property") or f.child_by_field_name("attribute") or f.child_by_field_name("name") or f.child_by_field_name("method")
                if recv is not None and last is not None and recv.type in (*_NAME, *_MEMBER):
                    low = _last(last, src).lower()
                    more |= {_last(recv, src)} if low in _GROWS else set()
                    dirty |= {_last(recv, src)} if low in _SHRINKS else set()
            if t in _DEFINE or t in _LAMBDA:
                fn = _last(n.child_by_field_name("name"), src) or fn or "<fn>"
            stack.extend((c, cls, fn) for c in reversed(n.named_children))
        return {k: (*v, k[1] in more, src) for k, v in out.items() if k[1] not in dirty}

    # ------------------------------------------------------------ 이름 → 적힌 곳
    def find(self, fn: dict, segs: list) -> tuple | None:
        """이 함수에서 쓰는 이름 → (레포, 파일, 언어, 클래스, 이름)"""
        g, repo, file, lang = self.g, fn["repo"], fn["file"], fn["lang"]
        name, up, own = segs[-1], segs[:-1], fn.get("cls") or ""
        if not up or up[-1] in ("this", "self", "cls", "static", own):
            for c in (cc for c in g.resolver.own_class(fn) or [] for cc in g._chain_of(c)) if own else ():
                if (c["name"], name) in self.scan(c["repo"], c["file"], lang):
                    return c["repo"], c["file"], lang, c["name"], name
            here = self.scan(repo, file, lang)
            if ("", name) in here:
                return repo, file, lang, "", name
            got = [k for k in here if k[1] == name]
            if len(got) == 1:
                return repo, file, lang, *got[0]
            if up:
                return None
            if lang == "go":                                 # 같은 패키지의 다른 파일
                folder = file.rpartition("/")[0]
                return next(((repo, f, lang, "", name) for f in sorted(g.repo_files.get(repo, ())) if f.endswith(".go") and f != file and f.rpartition("/")[0] == folder and ("", name) in self.scan(repo, f, lang)), None)
            return self._brought(g.funcs.get(g.file_scope.get((repo, file)) or ""), name, 0)
        if lang == "python" and up[-1] == "settings":        # Django
            got = [(r, f) for (r, f) in g.file_scope if r == repo and f.endswith(".py") and "settings" in f and self.box.sv.same(repo, f, file) and ("", name) in self.scan(r, f, lang)]
            return (*got[0], lang, "", name) if len(got) == 1 else None
        for c in g.classes.get((repo, up[-1]), []):
            if self.box.sv.same(repo, c["file"], file) and (c["name"], name) in self.scan(repo, c["file"], c.get("lang") or lang):
                return repo, c["file"], c.get("lang") or lang, c["name"], name
        top = g.funcs.get(g.file_scope.get((repo, file)) or "") or {}
        imp = (top.get("imports") or {}).get(up[-1])
        if len(up) == 1 and imp and imp.get("mod") and lang in (*JS, "python"):                     # const conf = require('./conf') · from . import conf
            mods = [imp["mod"]] if imp.get("name") in (None, "", "*", "default") or lang in JS else [imp["mod"] + ("" if imp["mod"].endswith(".") else ".") + imp["name"], imp["mod"]]
            return next(((r, f, lang, "", name) for m in mods for r, f in g.resolver.resolve_module(top, m) if ("", name) in self.scan(r, f, lang)), None)
        return None

    def _brought(self, top: dict | None, name: str, depth: int) -> tuple | None:
        """import { OPEN } from './paths' · from .paths import OPEN"""
        imp = ((top or {}).get("imports") or {}).get(name) or ((top or {}).get("reexports") or {}).get(name)
        if not imp or not imp.get("mod") or depth > 4 or top["lang"] not in (*JS, "python"):
            return None
        want = imp.get("name") or name
        for r, f in self.g.resolver.resolve_module(top, imp["mod"]):
            t = self.g.funcs.get(self.g.file_scope.get((r, f)) or "")
            for n in (want, name) if want not in ("*", "default") else ("exports", name):
                if t and ("", n) in self.scan(r, f, t["lang"]):
                    return r, f, t["lang"], "", n
            got = self._brought(t, want, depth + 1)
            if got:
                return got
        return None

    # ------------------------------------------------------------ 값
    def value(self, run: Run, segs: list):
        """이름의 값. 짧은 글 · 정규식 · 그것들의 목록 · 열쇠를 적은 묶음만 안다"""
        if (v := self.filled.named(run.fn, segs)) is not None:
            return v
        at = self.find(run.fn, segs)
        return self.at(at) if at is not None else None

    def at(self, at: tuple, sure: bool = False):
        """(레포, 파일, 언어, 클래스, 이름) 에 적힌 값. sure: 이름이 소문자여도 바뀌지 않는 값으로 본다"""
        if at not in self.vals:
            self.vals[at] = None                             # A = [...B] · B = [...A]
            repo, file, lang, cls, name = at
            node, fixed, loose, src = self.scan(repo, file, lang)[(cls, name)]
            top = self.g.funcs.get(self.g.file_scope.get((repo, file)) or "")
            if top is not None:
                self.vals[at] = self.plain(self.work({**top, "cls": cls}, src, node), fixed or sure, loose)
        return self.vals[at]

    def work(self, top: dict, src: bytes, node):
        """함수 밖에 적힌 식의 값"""
        if self.deep > 6:
            return None
        self.deep += 1
        try:
            return Run(self.box, top, src, family(top["lang"]), "help", "none", False, 1).ev(node)[0]
        finally:
            self.deep -= 1

    @staticmethod
    def plain(v, fixed: bool, loose: bool):
        if isinstance(v, Shape):
            return v.put("…", None) if loose else v
        if isinstance(v, (Lit, Rx)):
            return v if fixed else None
        if isinstance(v, tuple):
            return (*(x if isinstance(x, (Lit, Rx, Shape)) else None for x in v), *((None,) if loose else ()))
        return v if fixed and not loose and (isinstance(v, int) or isinstance(v, str) and v in (YES, NO, BLANK)) else None


_ARG = re.compile(r"[(\[,] ?(?:(?:value|name|Name) ?= ?)?([A-Za-z_$][\w.:$]*)(?=[)\],])")
_ASK = ("header", "cookie", "query", "form", "param", "body", "args", "req", "get", "post", "server", "json", "data", "env", "meta")
_MARKS = {"CookieValue", "RequestHeader", "RequestParam", "PathVariable", "HeaderParam", "QueryParam", "CookieParam", "FormParam", "PathParam", "FromHeader", "FromQuery", "RestHeader", "RestCookie", "RestQuery", "Headers", "Cookies"}


class Names:
    """요청에서 읽는 이름을 상수로 적은 자리: request.getHeader(Hdr.USER_ID), req.headers[USER_HEADER], @CookieValue(LOGIN_COOKIE)"""

    def __init__(self, g):
        self.g, self.memo, self.flat, self.box = g, {}, {}, None

    def fill(self, fn: dict, text: str) -> str:
        """상수 자리에 그 값을 적어 넣은 글 (모르는 이름은 그대로 둔다)"""
        out, last = [], 0
        for m in _ARG.finditer(text):
            w, i = m.group(1), m.start()
            if w in _WORDS or fn["lang"] != "go" and w.lower() == w or not self._asks(text, i):
                continue
            v = self.text(fn, w.strip(":"))
            if v:
                out += [text[last:m.start(1)], '"', v, '"']
                last = m.end(1)
        return "".join([*out, text[last:]]) if out else text

    def passes(self):
        if self.box is None:
            from .modules import services
            from .passes import Passes
            self.box = Passes(self.g, services(self.g))
        return self.box

    @staticmethod
    def _asks(text: str, i: int) -> bool:
        """요청에서 이름으로 꺼내는 자리의 인자인가"""
        d, end = 0, max(0, i - 200)
        if text[i] == ",":                                   # CookieUtil.read(request, LOGIN_COOKIE)
            while i > end and d >= 0:
                i -= 1
                d += (text[i] in ")]}") - (text[i] in "([{")
            if d >= 0:
                return False
        j = i
        while j and (text[j - 1].isalnum() or text[j - 1] in "_$"):
            j -= 1
        w = text[j:i]
        return text[i] == "(" and (w in _READS or "ookie" in w or "eader" in w) or text[i] == "[" and any(x in w.lower() for x in _ASK)

    def text(self, fn: dict, name: str) -> str:
        k = (fn["repo"], fn["file"], fn.get("cls") or "", name)
        if k not in self.memo:
            segs = [s.strip("$") for s in name.replace("::", ".").split(".") if s.strip("$")]
            self.memo[k] = self._text(fn, segs) if 0 < len(segs) < 6 else ""
        return self.memo[k]

    def said(self, fn: dict, name: str) -> str:
        """상수에 적은 긴 글 그대로 (따옴표까지). 클래스 밖에 적은 것만: const FIND = `SELECT …` · queries.FIND"""
        segs = [s.strip("$") for s in name.replace("::", ".").split(".") if s.strip("$")]
        k = (fn["repo"], fn["file"], "", "\0" + name)
        if k not in self.memo:
            at = self._where(fn, segs) if 0 < len(segs) < 4 and fn["lang"] not in ("java", "kotlin", "csharp") else None
            n, sure, _more, src = self.passes().consts.scan(*at[:3])[at[3:]] if at is not None else (None, False, None, b"")
            self.memo[k] = src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None and (sure or segs[-1].isupper() or fn["lang"] in ("go", "php")) else ""
        return self.memo[k]

    def _where(self, fn: dict, segs: list):
        g, last, up, lang, box = self.g, segs[-1], segs[:-1], fn["lang"], self.passes().consts
        at = box.find(fn, segs)
        if at is None and lang == "go" and up:               # 다른 패키지의 상수: hdr.UserID
            at = next(((fn["repo"], f, lang, "", last) for f in sorted(g.repo_files.get(fn["repo"], ())) if f.endswith(".go") and f.rpartition("/")[0].rpartition("/")[2] == up[-1] and ("", last) in box.scan(fn["repo"], f, lang)), None)
        return at

    def _text(self, fn: dict, segs: list) -> str:
        g, last, up, lang = self.g, segs[-1], segs[:-1], fn["lang"]
        if lang in ("java", "kotlin", "csharp"):
            own = not up or up[-1] in ("this", "self", fn.get("cls"))
            for c in [x for c in g.resolver.own_class(fn) or [] for x in g._chain_of(c)] if own else g.classes.get((fn["repo"], up[-1])) or []:
                if last in (c.get("consts") or {}):
                    return _short(c["consts"][last])
            return self._only(fn["repo"], up[-1] if up and not own else "", last)       # import static · 최상위 상수 · 함께 쓰는 라이브러리
        box, at = self.passes().consts, self._where(fn, segs)
        if at is not None:
            n, sure, _more, src = box.scan(*at[:3])[at[3:]]
            return _short(src[n.start_byte:n.end_byte].decode("utf-8", "replace")) if sure or last.isupper() or lang in ("go", "php") else ""
        if len(segs) == 2 and (at := box.find(fn, segs[:1])) is not None:                # const HEADERS = { USER: 'x-user-id' }
            n, _sure, more, src = box.scan(*at[:3])[at[3:]]
            for p in n.named_children if not more and n.type in ("object", "dictionary") else ():
                kv = p.named_children
                if len(kv) == 2 and src[kv[0].start_byte:kv[0].end_byte].decode("utf-8", "replace").strip("\"'`") == last:
                    return _short(src[kv[1].start_byte:kv[1].end_byte].decode("utf-8", "replace"))
        return ""

    def _only(self, repo: str, cls: str, name: str) -> str:
        """이 저장소에 (없으면 함께 분석하는 저장소들에) 그 이름의 값이 하나뿐이면 그 값"""
        if not self.flat:
            self.flat = {"": {}}
            g = self.g
            rows = [(r, n, c.get("consts") or {}) for (r, n), lst in g.classes.items() for c in lst] + \
                   [(f["repo"], "", {v: a[0].get("text") for v, a in (f.get("assigns") or {}).items() if a}) for f in g.funcs.values() if f["kind"] == "file" and f["lang"] == "kotlin"]
            for r, n, consts in rows:
                for k, v in consts.items():
                    if v := _short(v):
                        for w in ((r, k), (r, n, k), ("", k), ("", n, k)):
                            self.flat.setdefault(w, set()).add(v)
        got = next((s for w in (((repo, cls, name), ("", cls, name)) if cls else ((repo, name), ("", name))) if (s := self.flat.get(w))), ())
        return next(iter(got)) if len(got) == 1 else ""


def _short(v) -> str:
    """따옴표로 적은 짧은 글 하나이면 그 글"""
    v = v.strip() if isinstance(v, str) else ""
    return v[1:-1] if 2 < len(v) < 80 and v[0] == v[-1] and v[0] in "\"'`" and v[0] not in v[1:-1] and "${" not in v and "\n" not in v else ""


from .reqread import _BY_NAME  # noqa: E402
_READS = _BY_NAME | _MARKS
_WORDS = {"this", "true", "false", "null", "None", "True", "False", "nil", "undefined", "self"}
