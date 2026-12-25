"""이 응답을 브라우저가 HTML 로 열지 않는가.

application/json · text/plain · image/* 로 온 응답의 태그는 실행되지 않으므로, 거기에 외부 값이 들어가는 것은 XSS 가 아니다.
형식은 셋 가운데 하나로 정해진다: 적어 둔 Content-Type, 넘긴 값의 타입(객체 · 목록이면 프레임워크가 JSON 으로 바꾼다), JSON 으로 바꾸는 호출.
어느 것도 분명하지 않으면 None 을 돌려주고, 그 자리는 그대로 후보로 남는다."""
from __future__ import annotations

import re

from ..common import guarded
from .pathrules import close

_JVM = ("java", "kotlin")
_JS = ("javascript", "typescript", "tsx")
_KEY = re.compile(r"(?i)content.?type")
_SETS = frozenset(("setheader", "addheader", "header", "set", "append", "add", "writehead"))                  # 이름과 값을 받는 것
_TYPES = frozenset(("setcontenttype", "contenttype", "type"))                                                     # 값만 받는 것
# 그대로 글이나 파일로 나가는 타입. 이것 말고 이름이 있는 타입은 객체라서 JSON 이 된다
_RAW = frozenset(("string", "charsequence", "stringbuilder", "stringbuffer", "stringwriter", "object", "any", "serializable", "comparable", "byte", "bytearray", "char", "character", "bytebuffer", "databuffer", "file", "path", "blob",
                  "clob", "reader", "publisher", "flux", "mono", "optional", "supplier", "callable", "future", "completablefuture", "deferredresult", "responseentity", "httpentity", "bodybuilder", "modelandview", "model", "node", "element",
                  "document", "var", "val", "def", "auto", "t", "it", "unit", "void", "nothing"))
_RAW_END = ("stream", "streamingresponsebody", "resource", "view", "html", "writer", "template", "string", "bytes")
_MAKES = re.compile(r"^(?:java\.util\.)?(?:Map|List|Set|Collections|Arrays|ImmutableMap|ImmutableList|ImmutableSet|Maps|Lists)\.\w+\s*(?=\()|^(?:mapOf|listOf|setOf|mutableMapOf|mutableListOf|emptyList|emptyMap|arrayListOf|hashMapOf)\s*(?=\()")
_JSONP = re.compile(r"(?i)callback|jsonp")
_FETCH = re.compile(r"\.(?:find|findAll|findMany|findAndCountAll|toArray|aggregate|findOne|findByPk|findById|findUnique|findFirst)\s*(?=\()")


def media(text: str) -> bool | None:
    """형식을 적은 글(MediaType.APPLICATION_JSON · 'text/plain; charset=utf-8')이 HTML 이 아닌가. 모르면 None"""
    s = text.lower().replace("_", "/").strip(" '\"`;)")
    if any(w in s for w in ("html", "svg", "xml", "xsl")):
        return False
    return True if s in ("text", "txt", "plain") or any(w in s for w in ("json", "text/plain", "image/", "octet", "pdf", "csv", "/zip", "video/", "audio/", "font/", "event-stream", "event/stream")) else None


def _spans(t: str) -> bool:
    """글 전체가 호출 하나(이어 부른 것 포함)인가: a.b(x).c(y)"""
    i = t.find("(")
    while 0 < i < len(t):
        j = close(t, i)
        if j >= len(t) - 1:
            return True
        k = j + 1
        while k < len(t) and (t[k].isalnum() or t[k] in "_$.?!\n\t <>"):
            k += 1
        if t[j + 1:].lstrip()[:1] not in (".", "?", "!") or k >= len(t) or t[k] != "(":
            return False
        i = k
    return False


class Bodies:
    def __init__(self, g):
        self.g, self._set = g, {}

    @guarded(None)
    def plain(self, fn: dict, call: dict, args: list) -> str | None:
        """이 응답이 HTML 로 열리지 않는 까닭"""
        if any(_JSONP.search(a.get("text") or "") for a in args):
            return None                                      # callback(…): 형식이 무엇이든 <script src> 로 불러 실행할 수 있다
        got = self._declared(fn, call)
        if got is not None:
            return "응답의 Content-Type 이 HTML 이 아님" if got else None
        if not args:
            return None
        if fn["lang"] in _JVM and (call["name"] == "ResponseEntity" or (call.get("recv") or "").startswith("ResponseEntity")):
            ok = self._object(fn, args[0]) or self._returns_object(fn)
        else:
            ok = fn["lang"] in _JS and all(self._json(fn, a.get("text") or "", call, call["name"] == "send") for a in args)
        return "객체를 JSON 으로 바꾸어 보내는 응답 (브라우저가 태그로 읽지 않는다)" if ok else None

    # ------------------------------------------------------------------ 적어 둔 형식
    def _types_of(self, c: dict) -> bool | None:
        """이 호출이 형식을 정하는 것이면 HTML 이 아닌가. 형식을 정하지 않거나 모르면 None"""
        n, xs = c["name"].lower(), [x.get("text") or "" for x in c.get("args") or []]
        if n in _TYPES and len(xs) == 1:
            return media(xs[0])
        if n in _SETS and xs and (m := _KEY.search(xs[0] if n != "writehead" else " ".join(xs))):
            rest = xs[1] if n != "writehead" and len(xs) > 1 else " ".join(xs)[m.end():].split(",")[0]
            return media(rest)
        return None

    def _is_setter(self, c: dict) -> bool:
        n, xs = c["name"].lower(), [x.get("text") or "" for x in c.get("args") or []]
        return n in _TYPES and len(xs) == 1 or n in _SETS and bool(xs) and _KEY.search(xs[0] if n != "writehead" else " ".join(xs)) is not None

    def _declared(self, fn: dict, call: dict) -> bool | None:
        """이어 부른 것(ResponseEntity.ok().contentType(…).body(x))이나 같은 함수에서 먼저 적은 형식"""
        g, c = self.g, call
        for _ in range(12):
            i = g.resolver.cid_index.get((fn["repo"], fn["file"], c.get("recv_cid") or ""))
            if i is None:
                break
            c = g.calls[i]
            if self._is_setter(c):
                return self._types_of(c)
        for a in call.get("args") or []:                     # HttpResponse(x, content_type="application/json")
            if a.get("name") in ("content_type", "mimetype", "media_type", "contentType"):
                return media(a.get("text") or "")
        if fn["id"] not in self._set:
            self._set[fn["id"]] = [x for x in g._calls_by_caller.get(fn["id"], []) if self._is_setter(x)]
        got, here = None, call.get("ctl") or []
        for x in self._set[fn["id"]]:
            ctl = x.get("ctl") or []
            v = self._types_of(x)
            if v is not True:                                # 갈래에 따라 HTML 일 수도 있다
                return False if v is False else None
            if x["line"] <= call["line"] and here[:len(ctl)] == ctl:
                got = True
        if got is None and any(re.search(r"(?i)json|text/plain|TEXT_PLAIN", str((a.get("kv") or {}).get("produces", ""))) for a in fn.get("annotations") or []):
            return True
        return got

    # ------------------------------------------------------------------ 객체를 돌려주는 Spring 응답
    def _type(self, t: str) -> bool:
        """이 타입의 값은 JSON 으로 나가는가"""
        t = (t or "").strip().rstrip("?").split("<")[0].split(".")[-1]
        low = t.lower().removesuffix("[]")
        return len(low) > 1 and low.isidentifier() and low not in _RAW and not low.endswith(_RAW_END) and (t[:1].isupper() or low in ("int", "long", "boolean", "double", "float", "short"))

    def _object(self, fn: dict, a: dict) -> bool:
        """넘긴 값이 글이 아니라 객체인가"""
        g, t = self.g, " ".join((a.get("text") or "").split())
        if t.startswith("(") and t[1:2].isupper():           # (UserDto) x
            i = close(t, 0)
            if t[i + 1:].strip().isidentifier():
                return self._type(t[1:i])
        if t.isidentifier():
            name = (fn.get("local_types") or {}).get(t) or (fn.get("param_types") or {}).get(t) or (g._field_type(fn["repo"], fn["cls"], t) if fn.get("cls") else "")
            if name and name not in ("var", "val"):
                return self._type(name)
            asg = [x for x in (fn.get("assigns") or {}).get(t, []) if not x.get("dead")]
            return bool(asg) and all((x.get("text") or "").strip() != t and self._object(fn, x) for x in asg)
        i = t.find("(")
        one = i > 0 and close(t, i) >= len(t) - 1            # 뒤에 .toString() 같은 것을 이어 부르지 않는다
        if t.startswith("new "):
            return one and self._type(re.split(r"[<(]", t[4:])[0])
        if one and _MAKES.match(t):
            return True
        if not _spans(t):
            return False
        cs = [c for c in a.get("calls") or [] if c.get("up") is None and c.get("cid")]
        if len(cs) != 1:
            return False
        i = g.resolver.cid_index.get((fn["repo"], fn["file"], cs[0]["cid"]))
        if i is None:
            return False
        if not g.calls[i].get("recv") and cs[0]["name"][:1].isupper() and g.resolver.resolve_type(cs[0]["name"], fn):
            return self._type(cs[0]["name"])                 # Kotlin UserDto(q)
        rets = [g.funcs[f].get("ret") for f in g.resolver.resolve(i)[0] if f in g.funcs]
        return bool(rets) and all(r and self._type(r) for r in rets)

    def _returns_object(self, fn: dict) -> bool:
        """메서드가 ResponseEntity<UserDto> 를 돌려준다고 적혀 있는가"""
        ls = self.g._file_lines(fn["repo"], fn["file"]) or []
        head = " ".join(ls[fn["line"] - 1:fn["line"] + 12])
        i = head.find(fn["name"] + "(")
        head = head[:i] if fn["lang"] == "java" else head[i:] if i >= 0 else ""
        j = head.rfind("ResponseEntity<") if fn["lang"] == "java" else head.find("ResponseEntity<")
        if i < 0 or j < 0 or fn["lang"] == "java" and "{" in head[j:]:
            return False
        inner = head[j + 15:]
        d = 1
        for n, ch in enumerate(inner):
            d += (ch == "<") - (ch == ">")
            if d == 0:
                return "?" not in inner[:n].split("<")[0] and self._type(inner[:n])
        return False

    # ------------------------------------------------------------------ Express
    def _json(self, fn: dict, text: str, call: dict, send: bool, depth: int = 0) -> bool:
        """res.send 에 넘긴 것이 객체 · 목록이거나(Express 가 JSON 으로 바꾼다), JSON.stringify 한 글로 시작하는가"""
        t = text.strip().rstrip(";").strip()
        if not t:
            return False
        if t.startswith("await ") and depth:
            m = _FETCH.search(t)                             # 디비에서 찾은 것은 객체거나 목록이거나 null 이다
            return send and m is not None and _spans(t[6:])
        if t[0] in "{[":
            return send and close(t, 0) >= len(t) - 1
        if t.startswith("JSON.stringify("):
            return close(t, 14) >= len(t) - 1
        if depth and t[0] in "\"'" and t[1:].find(t[0]) == len(t) - 2:
            return True                                      # 고정된 글
        if t[0] == "`" and t[-1] == "`" and len(t) > 1:    # `data: ${JSON.stringify(x)}\n\n`
            i, plain = 1, []
            while (j := t.find("${", i)) >= 0:
                k = close(t, j + 1)
                if not t[j + 2:].lstrip().startswith("JSON.stringify("):
                    return False
                plain.append(t[i:j])
                i = k + 1
            return i > 1 and "<" not in "".join(plain) + t[i:-1]
        if t.isidentifier() and depth < 2 and t not in (fn.get("params") or []):
            asg = [x for x in (fn.get("assigns") or {}).get(t, []) if not x.get("dead")]
            return bool(asg) and all((x.get("text") or "").strip() != t and self._json(fn, x.get("text") or "", call, send, depth + 1) for x in asg)
        return False
