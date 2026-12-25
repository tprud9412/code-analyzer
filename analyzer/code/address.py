"""요청 주소를 보고 확인을 건너뛰는 검사를 읽는다.

  if (OPEN.includes(req.path)) return next();
  boolean shouldNotFilter(HttpServletRequest r) { return MATCHER.match("/login/**", r.getServletPath()); }
  if request.endpoint in ("login", "static"): return

판정하는 기능의 주소를 알고 있으니 이런 조건은 참인지 거짓인지 정해진다. 변수 자리(/boats/:id)에 걸리면 모른다(None)."""
from __future__ import annotations

import re
from functools import lru_cache
from posixpath import normpath
from typing import NamedTuple
from urllib.parse import unquote

from . import redos
from .pathrules import ant_regex, close

ANY, MANY = "\x00", "\x01"                                   # 변수 자리 하나 · 몇 마디가 올지 모르는 자리
FREE, EXACT = "\x02", "\x03"                                 # 이 뒤는 보내는 쪽이 마음대로 붙인 글이다 · (맨 앞) 대소문자와 끝의 / 까지 같아야 같은 주소다
_WILD = re.compile("[\x00\x01]")
_VAR = re.compile(r"\{[^{}]{0,80}\}|<[^<>]{0,80}>|\[[^\[\]]{0,80}\]|:[A-Za-z_]\w{0,80}(?:\([^()]{0,80}\))?")


class Here(NamedTuple):
    """지금 판정하는 기능이 있는 곳"""
    path: str
    base: str = ""                                           # 라우터를 단 앞 주소: 익스프레스의 req.path 에는 들어 있지 않다
    ctx: str = ""                                            # 서비스의 기본 주소: 자바의 getRequestURI() 에는 들어 있다
    name: str = ""                                           # 처리 함수
    cls: str = ""                                            # 그 클래스
    end: str = ""                                            # 플라스크의 endpoint · 장고와 라라벨 라우트의 name
    raw: str = ""                                            # 보내는 쪽이 다르게 적은 주소: /admin?/login · /admin;.css · /%61dmin. 손질하지 않은 주소를 읽는 자리에만 이것이 들어 있다
    by: str = ""                                             # 어느 자리에 들어 있는가: "?" (req.url) · ";" (getRequestURI) · "/" (PHP_SELF)
    exact: bool = False                                      # /ADMIN · /admin/ 처럼 라우터는 같게 보지만 글자는 다른 주소를 넣어 보는 중이다
    space: str = ""                                          # PHP: 컨트롤러가 든 이름공간 (App\\Admin\\)


NOWHERE = Here("/\u2205/\u2205", name="\u2205", cls="\u2205", end="\u2205", space="\u2205")                # 어느 목록에도 들어 있지 않은 주소


class Lit(str):
    """코드에 적힌 짧은 글: 'POST' · 'authenticated' · '/login'"""


class Route(str):
    """그 기능의 주소, 또는 처리 함수 · 클래스의 이름"""


class Rx(str):
    """정규식"""


class Found(tuple):
    """PATTERN.matcher(uri) 의 (정규식, 주소): 아직 견주지 않았다"""


def route(path: str) -> str:
    """/boats/:id/{file:path} → 변수 자리를 표시한 글"""
    out = []
    for s in (path or "/").split("?")[0].split("/"):
        if s[:1] == "*" or s.endswith(("*", "+")) and s[:1] in ":[(" or s.startswith(("{*", "[...", "[[...", "(.*")) or ":path" in s or s.startswith("<path") or s[:1] == ":" and s[-1:] == "?":
            out.append(MANY)
        else:
            out.append(_VAR.sub(ANY, s))
    return "/".join(out)


def next_rx(src: str) -> str:
    """Next.js 의 matcher → 정규식. /docs/:path* · /((?!api|_next).*)"""
    out, i = "", 0
    while i < len(src):
        c = src[i]
        if c == ":" and src[i + 1:i + 2].isalpha():
            j = i + 1
            while j < len(src) and (src[j].isalnum() or src[j] == "_"):
                j += 1
            one = "[^/]+"
            if src[j:j + 1] == "(":
                k = close(src, j)
                one, j = "(?:" + src[j + 1:k] + ")", k + 1
            mod = src[j:j + 1] if src[j:j + 1] in ("*", "+", "?") and src[j:j + 1] else ""
            if mod and out.endswith("/"):
                more = f"(?:/{one}(?:/{one})*)" if mod in "*+" else f"(?:/{one})"
                out = out[:-1] + more + ("" if mod == "+" else "?")
            else:
                out += one + mod
            i = j + len(mod)
        elif c == "(":
            k = close(src, i)
            out, i = out + "(?:" + src[i + 1:k] + ")", k + 1
        else:
            out, i = out + (re.escape(c)), i + 1
    return out


# ------------------------------------------------------------ 견주기: 참 · 거짓 · 모름(None)
def _two(v: str, s: str) -> tuple:
    """견줄 두 글과, 글자 그대로 견주는가"""
    a = v.replace(FREE, "")
    return (a[1:], s, True) if a[:1] == EXACT else (a.lower(), s.lower(), False)


def equal(v: str, s: str):
    a, b, exact = _two(v, s)
    if not exact:
        a, b = a.strip("/"), b.strip("/")
    if a == b or ANY in a and a == route(b):                 # gin 의 c.FullPath() 는 적은 그대로 "/share/:key" 다
        return True
    if not _WILD.search(a):
        return False
    return None if re.fullmatch("".join("[^/]+" if c == ANY else ".*" if c == MANY else re.escape(c) for c in a), b) else False


def starts(v: str, s: str):
    a, b = (x.lstrip("/") for x in _two(v, s)[:2])
    head = _WILD.split(a)[0]
    return True if head.startswith(b) else None if len(head) < len(a) and b.startswith(head) else False


def ends(v: str, s: str):
    a, b, _ = _two(v, s)
    tail = _WILD.split(a)[-1]
    return True if tail.endswith(b) else None if len(tail) < len(a) and b.endswith(tail) else False


def holds(v: str, s: str):
    a, b, _ = _two(v, s)
    return True if any(b in x for x in _WILD.split(a)) else None if _WILD.search(a) else False


def pos(v: str, s: str):
    """처음 나오는 자리. 없으면 -1"""
    a, b, _ = _two(v, s)
    m, i = _WILD.search(a), a.find(b)
    return i if i >= 0 and i + len(b) <= (m.start() if m else len(a)) else None if m else -1


def samples(v: str, like: str = "") -> list:
    """변수 자리를 채운 보기들. like 의 같은 자리에 적힌 글도 넣어 본다"""
    v = v.replace(FREE, "").lstrip(EXACT)
    if not _WILD.search(v):
        return [v]
    a, b = v.split("/"), like.split("/")
    own = [["1", "abc", "a-b"][k % 3] if k < 3 else None for k in range(3)]
    out = ["/".join(s.replace(ANY, x).replace(MANY, x + "/" + x) for s in a) for x in own]
    if like:
        out.append("/".join(b[i] if i < len(b) and b[i].replace("-", "").replace("_", "").isalnum() and ANY in s else s.replace(ANY, "1").replace(MANY, "1/1") for i, s in enumerate(a)))
    return out


@lru_cache(4096)
def _rx(p: str):
    """그 언어의 정규식 → 파이썬 정규식. 오래 걸릴 수 있거나 읽지 못하면 None"""
    flags = 0
    if len(p) > 2 and p[0] in "#~@!%" and p.rfind(p[0]) > 0 or p[:1] == "/" and p.rfind("/") > 0 and set(p[p.rfind("/") + 1:]) <= set("imsxuUD") and "\\/" in p:              # PHP: '#^/login#i'
        i = p.rfind(p[0])
        p, tail = p[1:i], p[i + 1:]
        flags = re.I if "i" in tail else 0
    p = p.replace("\\/", "/").replace("\\z", "\\Z").replace("(?<", "(?P<").replace("(?P<=", "(?<=").replace("(?P<!", "(?<!")
    if len(p) > 400 or redos.analyze(p.removeprefix("(?i)"), "")["kind"] != "SAFE":
        return None
    try:
        return re.compile(p, flags)
    except (re.error, OverflowError):
        return None


def lead(p: str) -> Lit | None:
    """정규식이 가리키는 주소의 앞머리: ^\\/admin\\b → /admin"""
    p, out = p.removeprefix("(?i)").lstrip("^").replace("\\/", "/").replace("\\.", "."), ""
    for i, c in enumerate(p):
        if not (c.isalnum() or c in "/-_.") or p[i + 1:i + 2] in ("*", "?", "{"):
            break
        out += c
    return Lit(out) if out[:1] == "/" and len(out) > 1 else None


def _all(got: set):
    return got.pop() if len(got) == 1 else None


def fits(v: str, p: str, how: str = "search"):
    """정규식에 맞는가. how: search 어디든 · match 처음부터 · fullmatch 전체"""
    rx = _rx(p)
    return None if rx is None else _all({bool(getattr(rx, how)(x)) for x in samples(v)})


def glob(v: str, p: str, ant: bool = False):
    """/api/** 같은 무늬에 맞는가. ant: * 가 / 를 넘지 않는다"""
    if ant:
        p = p if p.startswith("/") else "/" + p
        rx, xs = ant_regex(p), ["/" + x.lstrip("/") for x in samples(v, p)]
        return _all({bool(rx.match(x) or rx.match(x.rstrip("/") + "/") or p.endswith("/**") and x.rstrip("/") == p[:-3].rstrip("/")) for x in xs})
    rx = re.compile("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in p.strip("/")), re.S)
    return _all({bool(rx.fullmatch(x.strip("/"))) for x in samples(v, p)})


def any_of(got: list):
    """하나라도 맞는가"""
    return True if True in got else None if None in got else False


# ------------------------------------------------------------ 주소를 읽는 자리
_ASKS = frozenset(("path", "pathname", "url", "originalurl", "requesturi", "request_uri", "servletpath", "path_info", "pathinfo", "full_path", "fullpath", "original_fullpath", "original_url", "absolutepath", "rawurl", "requesturl", "escapedpath", "localpath", "uri",
                   "routerpath", "php_self", "script_name", "decodedpath", "uri_string", "redirect_url", "baseurl", "base_url"))
_FROM = frozenset(("req", "request", "ctx", "context", "c", "r", "exchange", "env", "_server", "scope", "httpcontext", "event", "uriinfo", "uri", "url"))
_THRU = _FROM | {"nexturl", "path", "routeoptions", "_parsedurl", "server", "raw", "original", "info", "meta", "pathwithinapplication"}
_SELVES = ("self", "this", "cls", "yii", "app")
_TAILS = ("value", "tostring", "to_s", "string", "str", "decode", "pathwithinapplication", "tolowercase")


def _asked(text: str) -> list:
    segs = [s[3:].lstrip("_") if s.startswith("get") and len(s) > 3 else s for s in text.lower().replace("$", "").split(".")]
    while len(segs) > 1 and segs[0] in _SELVES:
        segs = segs[1:]
    while len(segs) > 1 and segs[-1] in _TAILS:
        segs = segs[:-1]
    return segs


def is_address(text: str) -> bool:
    """주소를 읽는 자리인가: uri.contains("login") 은 로그인했는지 묻는 말이 아니다"""
    segs = _asked(text)
    return len(segs) > 1 and segs[-1] in _ASKS


_RAW = {"js": ("url", "originalurl"), "python": ("url", "full_path"), "php": ("request_uri", "requesturi", "fullurl"), "ruby": ("fullpath", "original_fullpath", "url", "original_url", "request_uri"),
        "go": ("url", "requesturi", "originalurl"), "csharp": ("url", "rawurl")}


def loose(fam: str, segs: list) -> str:
    """보내는 쪽이 마음대로 붙인 글까지 들어 있는 자리인가 → 붙일 때 쓰는 글자. 자바의 getRequestURI() 에는 ; 뒤가, req.url · REQUEST_URI 에는 ? 뒤가 그대로 들어 있다"""
    last = segs[-1]
    if fam == "java":
        return ";" if last in ("requesturi", "requesturl") or segs[0] == "exchange" and last in ("path", "uri") else ""
    if last == "php_self":                                   # /admin.php/login.php 도 admin.php 가 돈다
        return "/"
    return "?" if last in _RAW.get(fam, ()) and "routeoptions" not in segs or fam == "js" and segs == ["event", "path"] else ""


def bare(v: str) -> Route:
    """? 뒤를 뗀 주소: new URL(req.url).pathname"""
    a, _, b = v.partition(FREE)
    return Route(a if b[:1] == "?" else v)


def read(here: Here, text: str, fam: str, reply: bool = False) -> Route | None:
    """이 자리가 요청의 주소(또는 처리 함수의 이름)를 읽는 것이면 그 값. reply: Fastify 의 훅이다"""
    if fam == "js" and text.split("(")[0] in ("getRequestURL", "getRequestPath") and text.rpartition(")")[2] in ("", ".pathname", ".href"):              # h3 (Nuxt): getRequestURL(event).pathname
        return Route((MANY if text.endswith(".href") else "") + here.path)
    if fam == "python" and text.endswith((".url_name", ".view_name")) and ("resolver_match" in text or "resolve(" in text):         # resolve(request.path_info).url_name
        return Route((MANY if text.endswith(".view_name") else "") + here.end)
    if fam == "php" and here.end and (text.endswith("currentRouteName") or text.endswith("getName") and "route" in text.lower()):              # Route::currentRouteName() · $request->route()->getName()
        return Route(here.end)
    if "[" in text or "(" in text:                           # open[req.path] 은 주소로 찾은 것이지 주소가 아니다
        return None
    segs = _asked(text)
    last, up = segs[-1], segs[-2] if len(segs) > 1 else ""
    if last in ("endpoint", "action", "action_name", "controller", "controller_name", "method", "fetch_method", "fetch_class", "class", "id", "__name__", "actionname", "controllername", "actionmethodname"):
        return named(here, last, up, segs, fam)
    if last not in _ASKS or len(segs) == 1 and last != "uri_string":
        return None
    if len(segs) > 1 and segs[0] not in _FROM and "request" not in segs[0] and not segs[0].endswith(("req", "exchange", "context")) or any(x not in _THRU for x in segs[1:-1]):
        return None
    path = here.raw if here.raw and loose(fam, segs) == here.by and not (fam == "java" and "uri" in segs[:-1] and "%" in here.raw) else here.path             # URI.getPath() 는 %61 을 풀어 준다
    if here.exact and last != "baseurl":
        seen = _seen(here, path, fam, last, up, segs, reply)
        seen = Route(seen.lower()) if ".tolowercase" in text.lower() else seen
        return seen if fam == "csharp" and not text.lower().endswith((".value", ".tostring")) else Route(EXACT + seen)          # Request.Path == "/admin" 은 대소문자를 가리지 않는다
    return _seen(here, path, fam, last, up, segs, reply)


def _seen(here: Here, path: str, fam: str, last: str, up: str, segs: list, reply: bool) -> Route:
    """그 자리에 보이는 주소"""
    if fam == "js":
        if last == "baseurl":
            return Route(here.base or "")
        if last in ("path", "url") and up in ("req", "request") and len(segs) == 2 and not reply and here.base and starts(path, here.base):         # 익스프레스: 라우터를 단 앞 주소는 빠져 있다
            return Route("/" + path[len(here.base):].lstrip("/"))
        return Route(path)
    if fam == "java":
        return Route(MANY + here.ctx + path if last == "requesturl" else here.ctx + path if last in ("requesturi", "path", "uri") and "servletpath" not in segs else path)
    if last in ("url", "uri", "base_url", "original_url") and fam != "go" or last == "fullurl":              # http://… 로 시작한다
        return Route(MANY + path)
    if fam == "php" and segs in (["request", "path"], ["request", "decodedpath"], ["uri", "uri_string"], ["uri_string"]):             # Laravel · CodeIgniter: 앞의 / 가 없다
        return Route(path.lstrip("/") or "/")
    return Route(path)


def named(here: Here, last: str, up: str, segs: list, fam: str) -> Route | None:
    """처리 함수 · 클래스의 이름을 읽는 자리"""
    name, cls = here.name, here.cls
    if last == "endpoint":
        return Route(here.end) if here.end and segs[0] == "request" else None
    if last == "__name__":
        return Route(name) if up in ("view_func", "view", "func", "endpoint") and name else None
    if fam not in ("ruby", "php") or not name:
        return None
    for w in ("action_", "action"):                          # actionLogin · action_login → login
        if name.startswith(w) and len(name) > len(w) and (w[-1] == "_" or name[len(w)].isupper()):
            name = name[len(w):]
            break
    cls = cls.split("\\")[-1].removesuffix("Controller").removeprefix("Controller_") or cls
    if fam == "ruby":
        cls = "".join("_" + c.lower() if c.isupper() and i and not cls[i - 1].isupper() else c.lower() for i, c in enumerate(cls.split("::")[-1]))
    if last in ("action", "action_name", "actionname", "actionmethodname", "fetch_method") or last == "method" and up == "router" or last == "id" and up == "action":
        return Route(name) if len(segs) == 1 and fam == "ruby" or up in ("params", "request", "router", "action", "param", "controller", "dispatcher") else None
    if last in ("controller", "controller_name", "controllername", "fetch_class") or last == "class" and up == "router" or last == "id" and up == "controller":
        return Route(cls) if cls and (len(segs) == 1 and fam == "ruby" or up in ("params", "request", "router", "controller", "param", "dispatcher")) else None
    return None


# ------------------------------------------------------------ 부르기
_STARTS = frozenset(("startswith", "starts_with", "start_with?", "hasprefix", "str_starts_with", "startswithsegments", "startswithany", "startswithignorecase"))
_ENDS = frozenset(("endswith", "ends_with", "end_with?", "hassuffix", "str_ends_with", "endswithany", "endswithignorecase"))
_HOLDS = frozenset(("contains", "includes", "include?", "str_contains", "__contains__", "containsany", "containsignorecase"))
_EQUALS = frozenset(("equals", "equalsignorecase", "eql?", "equalfold", "equal", "isequal", "isequaltostring"))
_IN = frozenset(("contains", "includes", "include?", "has", "in_array", "containskey", "exists", "member?", "contain", "array_key_exists", "key?", "has_key?", "containselement"))
_POS = frozenset(("indexof", "strpos", "stripos", "index", "find", "mb_strpos", "mb_stripos"))
_MATCH = frozenset(("matches", "match", "match?", "test", "exec", "matchstring", "ismatch", "fullmatch", "search", "containsmatchin", "preg_match", "find", "lookingat", "matchesentire", "simplematch", "fnmatch", "minimatch", "is", "isanymatch", "matchone", "fnmatchcase"))
_KEEP = frozenset(("tolowercase", "tolower", "lower", "downcase", "strtolower", "tolowerinvariant", "touppercase", "trim", "strip", "rstrip", "rtrim", "trimend", "trimright", "trimsuffix", "tostring", "to_s", "str", "string", "strval", "decode", "decodeuri",
                   "decodeuricomponent", "urldecode", "rawurldecode", "unquote", "normalize", "clean", "chomp", "removesuffix", "delete_suffix", "removeend", "create", "escapedpath", "value", "getorelse", "orelse", "normalizepath", "lowercase", "uppercase", "cleanpath",
                   "strip_tags", "htmlspecialchars", "stripslashes", "defaultstring", "nulltoempty", "ofnullable", "of", "requirenonnull", "valueof", "getpath", "parse", "intern"))
_CUT = frozenset(("split", "explode", "strtok", "partition", "tokenize", "split_part"))
_LESS = frozenset(("substring", "substr", "replace", "replacefirst", "replaceall", "str_replace", "preg_replace", "removeprefix", "delete_prefix", "trimprefix", "removestart", "ltrim", "lstrip", "trimstart", "trimleft", "slice", "remove", "sub", "delete"))


_DECODE = frozenset(("decode", "decodeuri", "decodeuricomponent", "urldecode", "rawurldecode", "unquote"))
_LOWER = frozenset(("tolowercase", "tolower", "lower", "downcase", "strtolower", "tolowerinvariant", "lowercase"))
ENV = ("process.env", "os.environ", "environ", "env", "import.meta.env", "$_env", "_env", "$_server")                  # 환경 변수를 담은 것
_NORM = frozenset(("normalize", "clean", "normalizepath", "cleanpath"))
_END = frozenset(("rstrip", "rtrim", "trimend", "trimright", "trimsuffix", "removesuffix", "delete_suffix", "removeend", "trim", "strip", "chomp"))


def _kept(low: str, v: Route, rest: list) -> Route:
    """뜻이 바뀌지 않게 다듬은 주소. 다르게 적은 주소를 넣어 보는 중이면 그것이 본래대로 돌아오는지가 중요하다"""
    if low in _DECODE:
        return Route(unquote(v)) if "%" in v else v
    if low in _LOWER and v[:1] == EXACT:
        return Route(v.lower())
    if low in _NORM and "/.." in v:
        a, mark, b = v.partition(FREE)
        return Route(normpath(a) + mark + b)
    return Route(v[:1] + v[1:].rstrip("/")) if low in _END and rest[:1] == ["/"] and v[:1] == EXACT else v


PLAIN = _KEEP | _LESS | _CUT | {"basename", "matcher"}      # 견주는 것이 아니라 다듬는 말


def flat(vals: list) -> list | None:
    """견줄 글들: 'a' · ('a', 'b') → [a, b]. 모르는 것이 있으면 None 이 들어 있다"""
    out = []
    for v in vals:
        out += [x if isinstance(x, (Lit, Rx)) else None for x in v] if isinstance(v, tuple) else [v if isinstance(v, (Lit, Rx)) else None]
    return out


def among(v: str, items) -> tuple:
    """이 가운데 하나와 같은가 → (답, 같은 글)"""
    got = [equal(v, x) if isinstance(x, Lit) else fits(v, x) if isinstance(x, Rx) else None for x in items]
    return any_of(got), next((x for x, y in zip(items, got) if y), "")


def _each(f, v: str, pats: list) -> tuple:
    got = [None if p is None else f(v, p) for p in pats]
    return any_of(got) if got else None, next((p for p, y in zip(pats, got) if y), "")


def call(low: str, recv: str, v0, vals: list, fam: str, src: str = ""):
    """주소를 견주거나 다듬는 부르기 → (답, 맞은 글). 주소와 상관없는 부르기면 None, 답이 None 이면 모른다. 답은 참 · 거짓 · 숫자 · 다듬은 주소다"""
    if isinstance(v0, Found):
        return (fits(v0[1], v0[0], {"matches": "fullmatch", "lookingat": "match"}.get(low, "search")), v0[0]) if low in ("matches", "find", "lookingat") else None
    at = next((i for i, v in enumerate(vals) if isinstance(v, Route)), -1)
    if isinstance(v0, Route):
        v, rest = v0, vals
    elif at >= 0:
        v, rest = vals[at], [x for i, x in enumerate(vals) if i != at]
        if isinstance(v0, tuple) and low in _IN | _POS:      # OPEN.contains(uri) · OPEN.indexOf(req.path)
            got, said = among(v, v0)
            return (got if low not in _POS else next((i for i, x in enumerate(v0) if x == said), 0) if got else -1 if got is False else None), said
        if isinstance(v0, Rx):
            if low == "matcher":
                return Found((v0, v))
            how = "fullmatch" if low in ("fullmatch", "matchesentire") or low == "matches" and fam == "java" else "match" if low == "match" and fam == "python" else "search"
            return (fits(v, v0, how), v0) if low in _MATCH else None
        if isinstance(v0, Lit) and low in _EQUALS:           # "/login".equals(uri)
            return equal(v, v0), v0
    else:
        return None
    if v[:1] == EXACT and ("ignorecase" in src.lower() or low in ("startswithsegments", "stripos", "mb_stripos", "strcasecmp", "equalfold", "casecmp?")):
        v = Route(v[1:])
        v0, vals = v if isinstance(v0, Route) else v0, [v if i == at else x for i, x in enumerate(vals)]
    if low in _KEEP and (not rest or low not in ("of", "create", "parse", "valueof")):
        return _kept(low, v, rest), ""
    if low in _LESS or low in _CUT:
        return _trimmed(low, v, rest, fam, src), ""
    if low == "basename":
        s = v.rstrip("/").rsplit("/", 1)[-1]
        return None if _WILD.search(s) else Route(s), ""
    if not rest:
        return None
    if low in _IN and isinstance(rest[0], tuple) and not isinstance(v0, Route):              # in_array($path, $open) · slices.Contains(open, path)
        return among(v, rest[0])
    pats = flat(rest[:1] if low in _POS | _MATCH else rest)
    if low in _STARTS:
        return _each(starts, v, pats)
    if low in _ENDS:
        return _each(ends, v, pats)
    if low in _EQUALS or low in ("strcmp", "strcasecmp"):
        got, said = _each(equal, v, pats[:1])
        return (got if low in _EQUALS or got is None else 0 if got else 1), said
    if low in _MATCH and (low not in ("find", "search", "is") or any(isinstance(p, Rx) for p in pats) or recv.split(".")[-1].lower().lstrip("\\") in ("re", "regex", "str", "request")):
        return _each(_how(low, recv, v0, fam), v, pats)
    if low in _HOLDS:
        return _each(holds, v, pats)
    if low in _POS and pats[:1] != [None]:
        i = pos(v, pats[0]) if isinstance(pats[0], Lit) else None
        return (False if i == -1 and fam == "php" else i), pats[0] if i is not None and i >= 0 else ""
    return None


def _how(low: str, recv: str, v0, fam: str):
    """이름과 부른 자리로 무늬의 종류를 가린다"""
    who = recv.lower().rsplit(".", 1)[-1].strip("_$@")
    if low in ("simplematch", "fnmatch", "minimatch", "is", "isanymatch", "fnmatchcase") or fam == "js" and who in ("micromatch", "mm", "picomatch"):
        return glob
    if fam == "java" and low == "match" or fam == "go" and low == "match" and who not in ("regexp", "re"):                # AntPathMatcher.match · path.Match
        return lambda v, p: glob(v, p, True)
    how = "fullmatch" if low in ("fullmatch", "matches") and (fam in ("java", "python") or low == "fullmatch") else "match" if low == "match" and fam == "python" else "search"
    return lambda v, p: fits(v, p, how)


def _trimmed(low: str, v: Route, rest: list, fam: str, src: str):
    """앞이나 뒤를 떼어 낸 주소"""
    lits, said = [x for x in rest if isinstance(x, Lit)], src.lower()
    if low in _CUT:
        by = lits[0] if lits else ""
        if by in ("?", ";", "#"):
            a, _, b = v.partition(FREE)
            one = Route(a if b[:1] == by else v)
            return one if low == "strtok" else (one, None)
        return tuple(None if _WILD.search(s) else Lit(s) for s in v.split("/")) if by == "/" and MANY not in v else None
    if "contextpath" in said or "context_path" in said:      # uri.substring(request.getContextPath().length())
        return Route(v)
    if low in ("ltrim", "lstrip", "trimstart", "trimleft", "removeprefix", "delete_prefix", "trimprefix", "removestart") and (not lits or lits[0] == "/") or low in ("substring", "substr", "slice") and rest[:1] == [1] and len(rest) == 1:
        return Route(EXACT + v[1:].lstrip("/") if v[:1] == EXACT else v.lstrip("/"))
    if lits and low in ("removeprefix", "delete_prefix", "trimprefix", "removestart", "replace", "replacefirst", "str_replace") and (lits[0] in v or not _WILD.search(v)):
        if low in ("removeprefix", "delete_prefix", "trimprefix", "removestart"):
            return Route(v[len(lits[0]):]) if starts(v, lits[0]) else Route(v)
        return Route(v.replace(lits[0], lits[1] if len(lits) > 1 else "")) if len(lits) > 1 or "\"\"" in src or "''" in src else None
    return Route(v) if low in ("replace", "replaceall", "preg_replace", "sub") and ("/+" in src or "\\/$" in src or "/$" in src) else None
