"""서버가 보내는 요청의 주소에서, 어느 서버로 갈지를 정하는 부분만 가려낸다.

SSRF 는 보낸 값이 서버 이름 자리에 들어갈 때 생긴다. `${base}/users/${id}` 의 id 는 이미 정해진 서버 안의 경로만 바꾼다.
  heads("`${base}/users/${id}`", "js")          → ["base"]
  heads("'https://api.x.com/v1/' + id", "js")   → []            서버가 정해져 있다
  heads("'https://' + host + '/v1'", "js")      → ["host"]
  heads("base + path", "js")                    → ["base", "path"]   path 가 "@evil.com" 이면 다른 서버로 간다
글을 끝까지 읽지 못했으면 None (모르면 줄이지 않는다).

브라우저를 다른 주소로 보내는 자리(go=True)에도 같은 것을 묻는다. 다른 사이트로 보낼 수 있는 것은 주소의 앞부분뿐이다.
  heads("'/login?next=' + v", "js", go=True)    → []            이 사이트 안에 머문다
  heads("'/' + v", "js", go=True)               → ["v"]         v 가 "/evil.com" 이면 "//evil.com" 이 된다
"""
from __future__ import annotations

import re

from .pathrules import close

_JS, _JVM = ("javascript", "typescript", "tsx", "js"), ("java", "kotlin")
_OPEN, _SHUT = "([{", ")]}"
# 주소를 만드는 이름들: 첫 인자가 주소다
_MAKES = {"url", "uri", "parse", "create", "string", "str", "tostring", "valueof", "of", "from", "fromhttpurl", "fromuristring", "httpget", "httppost", "httpput", "httpdelete", "httppatch",
          "parseuri", "tohttpurl", "tohttpurlornull", "request", "urlparse", "urlsplit", "parserequesturi"}
_SPACES = {"", "url", "uri", "http", "https", "httpx", "requests", "urllib", "parse", "util", "string", "strings", "fmt", "net", "java", "okhttp3", "org"}          # 값이 아니라 꾸러미의 이름
# 이어 부르는 것들 가운데 서버를 바꾸지 못하는 것: 경로 · 질의 · 마무리
_PATHS = {"path", "pathsegment", "pathsegments", "replacepath", "queryparam", "queryparams", "queryparamifpresent", "replacequery", "replacequeryparam", "query", "fragment", "build", "buildandexpand",
          "encode", "touri", "touristring", "tostring", "tourl", "expand", "appendpath", "appendencodedpath", "appendquery", "appendqueryparameter", "addpathsegment", "addpathsegments",
          "addencodedpathsegment", "addencodedpathsegments", "addqueryparameter", "addencodedqueryparameter", "setqueryparameter", "setpath", "setpathsegments", "setparameter", "setparameters",
          "addparameter", "addparameters", "newbuilder", "trim", "strip", "rstrip", "trimend", "trimright", "href", "searchparams", "set", "append", "joinpath", "withpath", "withquery", "updatequery",
          "extendquery", "withfragment", "copymergeparams", "copyaddparam", "copysetparam", "includequeryparams", "replacequeryparams", "chomp", "tos", "substring", "slice", "tolowercase", "lower", "string", "newinstance", "builder"}
_HOSTS = {"host", "sethost", "scheme", "setscheme", "authority", "encodedauthority", "port", "setport", "uri", "uricomponents", "hostwithport", "withhost", "withscheme", "withport"}
_NAMED = {"scheme", "netloc", "host", "hostname", "url", "username", "password", "port"}          # httpx.URL(u).copy_with(host=h) · urlparse(u)._replace(netloc=h)
_URL_KEYS = {"url", "uri", "baseurl", "base_url", "baseuri", "base_uri", "host", "hostname", "href", "origin", "port", "protocol", "proxy", "endpoint", "prefixurl"}
_STEPS = 400
WHOLE = {"js-headless-setcontent", "js-wkhtml", "java-jdbc-url"}                    # 주소가 아니라 글 전체가 위험한 자리
# 브라우저를 다른 주소로 보내는 규칙들 (앱의 화면 열기 · 서버 안에서 넘기기는 주소의 뒷부분도 위험하므로 넣지 않는다)
GOES = frozenset(("java-redirect", "java-redirect-mav", "java-return-redirect", "java-redirect2", "java-location", "java-location-map", "java-location-hdr", "java-location-entity", "py-redirect",
                  "py-tornado-redirect", "py-send-header-location", "py-location-header", "php-header-location", "php-redirect", "php-laravel-redirect-to", "js-redirect", "js-next-redirect",
                  "js-location-header", "js-location-sethdr", "js-location-assign", "js-location-call", "go-redirect", "go-ctx-redirect", "go-header-location", "cs-redirect", "rb-redirect"))
_LEADS = ("location:", "redirect:")                          # header("Location: …") · return "redirect:…"
_ROUTES = {"urlfor", "reverse", "reverselazy", "route", "generateurl", "createurl", "siteurl", "baseurl", "pathfor", "action", "temporarysignedroute", "signedroute"}          # 이름으로 이 사이트의 주소를 만드는 것
_MINE = {"getservername()", "getserverport()", "getscheme()", "host", "hostname", "protocol", "scheme", "getheader('host')", "get('host')", "header('host')", "headers['host']", "hosturl", "urlroot",
         "buildabsoluteuri()", "getrequesturl()", "nexturl", "nexturl.clone()"}


# 보내는 쪽이 Host 머리글에 적은 것을 그대로 돌려주는 말
_HOST_SAID = ("headers.host", "headers['host']", "get('host')", "header('host')", "http_host", "request.host", "req.host", "r.host", "r.url.host", "getservername()", "get_host()", "x-forwarded-host", "headers.get(host")


def by_host(texts: list) -> bool:
    """이동할 주소를 Host 머리글로 만드는가: 'https://' + req.headers.host + req.url"""
    return any(w in "".join(t.split()).lower().replace('"', "'").replace("`", "'") for t in texts for w in _HOST_SAID)


# 머리글로 직접 적는 Location. 브라우저는 3xx 일 때만 따라간다
_HEADER = frozenset(("java-location", "java-location-hdr", "java-location-map", "java-location-entity", "py-send-header-location", "py-location-header", "php-header-location", "js-location-header", "js-location-sethdr",
                     "go-header-location"))
_MADE = ("statuscreated", "statusaccepted", "status.created", "status.accepted", "201created", "202accepted", "sccreated", "scaccepted")
_MOVED = ("statusfound", "status.found", "scfound", "302found", "seeother", "movedper", "movedtemp", "temporaryredirect", "permanentredirect", "redirect(")
_NUM = re.compile(r"(?<![\w.\"'/-])(\d{3})(?![\w.\"'/-])")


def made(rule: str, src: str) -> bool:
    """새로 만든 것의 주소를 알려 주는 Location 인가 (201 Created · 202 Accepted). 같은 함수에 3xx 로 답하는 갈래가 있으면 아니다"""
    if rule not in _HEADER:
        return False
    t, nums = src.lower().replace("_", "").replace(" ", ""), set(_NUM.findall(src))
    return ("201" in nums or "202" in nums or any(w in t for w in _MADE)) and not nums & {"300", "301", "302", "303", "307", "308"} and not any(w in t for w in _MOVED)


HOST_NOTE = " · 호스트 고정 (경로/쿼리만 조작 가능: 내부 API 경로 조작)"          # 이 말이 붙은 요청은 경로를 통째로 고르게 하는지 다시 본다 (trace.py)


class _Cut(Exception):
    """글이 중간에 잘렸거나 읽지 못하는 꼴이다"""


def _end(t: str, i: int) -> int:
    """t[i] 에서 시작하는 따옴표나 괄호가 끝나는 자리의 다음"""
    c, n = t[i], len(t)
    if c in "\"'`":
        if c != "`" and t[i:i + 3] == c * 3:
            j = t.find(c * 3, i + 3)
            if j < 0:
                raise _Cut
            return j + 3
        i += 1
        while i < n:
            if t[i] == "\\":
                i += 2
            elif c == "`" and t[i:i + 2] == "${":
                i = _end(t, i + 1)
            elif t[i] == c:
                return i + 1
            else:
                i += 1
        raise _Cut
    i += 1
    while i < n:
        if t[i] in "\"'`" or t[i] in _OPEN:
            i = _end(t, i)
        elif t[i] in _SHUT:
            return i + 1
        else:
            i += 1
    raise _Cut


def _cuts(t: str, at) -> list:
    """맨 바깥에서 at(글, 자리) 이 돌려준 길이만큼을 칼자리로 삼아 나눈 조각들"""
    out, start, i = [], 0, 0
    while i < len(t):
        k = at(t, i)
        if k:
            out.append(t[start:i].strip())
            i += k
            start = i
        elif t[i] in "\"'`" or t[i] in _OPEN:
            i = _end(t, i)
        elif t[i] in _SHUT:
            raise _Cut
        else:
            i += 1
    return out + [t[start:].strip()]


def _slashed(t: str) -> bool:
    """'/' 로 시작하는지 보고 고르는 식인가"""
    s = "".join(t.split()).replace('"', "'").replace("`", "'").lower()
    return any(w in s for w in ("startswith('/')", "[0]==='/'", "[0]!=='/'", "[0]=='/'", "[0]!='/'", "charat(0)==='/'", "charat(0)!=='/'", "charat(0)=='/'", "hasprefix(", "starts_with(", "start_with?('/')"))


def _comma(t: str, i: int) -> int:
    return t[i] == ","


def _plus(t: str, i: int) -> int:
    return t[i] == "+" and t[i - 1:i] != "+" and t[i + 1:i + 2] not in ("+", "=")


def _dot(t: str, i: int) -> int:
    return t[i] == "." and not (t[i - 1:i].isdigit() and t[i + 1:i + 2].isdigit()) and t[i + 1:i + 2] not in (".", "=") and t[i - 1:i] != "."


def _either(t: str, i: int) -> int:
    """a || b · a ?? b · a or b: 둘 가운데 하나다"""
    return 2 if t[i:i + 2] in ("||", "??", "?:") else 4 if t[i:i + 4] == " or " else 0


def _branches(t: str, lang: str) -> list | None:
    """골라 쓰는 식의 갈래들: 조건 ? a : b · a if 조건 else b · a || b"""
    if lang == "python":
        got = _cuts(t, lambda t, i: 4 if t[i:i + 4] == " if " else 6 if t[i:i + 6] == " else " else 0)
        if len(got) >= 3:
            return got[::2] if len(got) % 2 else got
    elif "?" in t and lang not in ("go",):
        got = _cuts(t, lambda t, i: t[i] == "?" and t[i + 1:i + 2] not in ("?", ".", ":", "-", "[") and t[i - 1:i] != "?")
        if len(got) > 1:
            rest = _cuts("?".join(got[1:]), lambda t, i: t[i] == ":" and t[i + 1:i + 2] != ":" and t[i - 1:i] not in (":", "?"))
            return rest if len(rest) > 1 else None
    got = _cuts(t, _either)
    return got if len(got) > 1 else None


def _marks(s: str, args: list) -> list:
    """'%s/x/%s' · '{}/x/{0}' 에 인자를 끼운 조각들"""
    out, buf, i, k = [], "", 0, 0
    while i < len(s):
        if s[i] == "%" and s[i + 1:i + 2] == "%":
            buf += "%"
            i += 2
            continue
        j = i
        if s[i] == "%":
            j = i + 1
            while j < len(s) and s[j] in "0123456789$.-+# ":
                j += 1
            j = j + 1 if j < len(s) and s[j].isalpha() else i
            if s[i + 1:i + 2] == "(":                        # %(host)s
                raise _Cut
        elif s[i] == "{" and (e := s.find("}", i)) > 0 and (s[i + 1:e].split(":")[0].isdigit() or e == i + 1):
            j = e + 1
        if j == i:
            buf += s[i]
            i += 1
            continue
        no = s[i + 1:j - 1].split("$")[0].split(":")[0]
        n = int(no) - (s[i] == "%") if no.isdigit() and (s[i] == "{" or "$" in s[i:j]) else k
        k += 1
        out += [("s", buf), ("e", args[n])] if n < len(args) else [("s", buf + "?")]
        buf, i = "", j
    return out + [("s", buf)]


def _text(t: str, lang: str) -> list | None:
    """글자 하나(끼워 넣기 포함)를 조각으로: `${a}/x` → [("e", "a"), ("s", "/x")]. 글자가 아니면 None"""
    i = 0
    while i < len(t) and i < 4 and t[i] in "fFrRbBuU$@":
        i += 1
    if i >= len(t) or t[i] not in "\"'`" or _end(t, i) != len(t):
        return None
    pre, q = t[:i].lower(), 3 if t[i] != "`" and t[i:i + 3] == t[i] * 3 and len(t) >= i + 6 else 1
    s = t[i + q:len(t) - q]
    holes = {"js": "${"}.get("js" if t[i] == "`" and lang != "go" else "", "") or ("{" if lang == "python" and "f" in pre or lang == "csharp" and "$" in pre else "#{" if lang == "ruby" and t[i] == '"' else
                                                                                   "\\(" if lang == "swift" else "$" if lang in ("php", "kotlin") and t[i] == '"' else "")
    if not holes:
        return [("s", s)]
    out, buf, i = [], "", 0
    while i < len(s):
        if s[i] == "\\" and holes != "\\(":
            buf += s[i:i + 2]
            i += 2
        elif holes == "{" and s[i:i + 2] in ("{{", "}}"):
            buf += s[i]
            i += 2
        elif holes == "$" and lang == "php" and s[i:i + 2] == "{$":
            j = _end(s, i)
            out, buf, i = out + [("s", buf), ("e", s[i + 1:j - 1])], "", j
        elif holes == "$" and s[i] == "$" and (s[i + 1:i + 2].isalpha() or s[i + 1:i + 2] == "_"):
            j = i + 1
            while j < len(s) and (s[j].isalnum() or s[j] == "_"):
                j += 1
            if lang == "php" and s[j:j + 2] == "->" and s[j + 2:j + 3].isalpha():
                j += 2
                while j < len(s) and (s[j].isalnum() or s[j] == "_"):
                    j += 1
            elif lang == "php" and s[j:j + 1] == "[":
                j = s.find("]", j) + 1 or len(s)
            out, buf, i = out + [("s", buf), ("e", s[i if lang == "php" else i + 1:j])], "", j
        elif s.startswith("${" if holes == "$" else holes, i):
            a = i + len("${" if holes == "$" else holes) - 1
            j = _end(s, a)
            x = s[a + 1:j - 1]
            if holes == "{":                                 # {x!r} · {x:>3}
                x = _cuts(x, lambda t, k: t[k] == ":" and lang != "js" or t[k] == "!" and t[k + 1:k + 2] in ("r", "s", "a"))[0]
            out, buf, i = out + [("s", buf), ("e", x)], "", j
        else:
            buf += s[i]
            i += 1
    return out + [("s", buf)]


def _chain(t: str) -> tuple | None:
    """a.b(x).c(y) → ("a", [("b", ["x"]), ("c", ["y"])]). 이런 꼴이 아니면 None"""
    i, n, root, segs = 0, len(t), "", []
    if t[0] in "\"'`":                                       # "%s/x".formatted(base)
        i = _end(t, 0)
        root, i = t[:i], i + 1
        if t[i - 1:i] != ".":
            return None
    while i < n:
        j = i
        while j < n and (t[j].isalnum() or t[j] in "_$@\\!?"):
            j += 1
        name, args = t[i:j].strip("?!"), None
        if j < n and t[j] == "<" and (k := t.find(">(", j)) > 0:                     # get<String>(…)
            j = k + 1
        if j < n and t[j] == "(":
            e = _end(t, j)
            args, j = [x for x in _cuts(t[j + 1:e - 1], _comma) if x], e
        elif j < n and t[j] == "[":
            j = _end(t, j)
        if not name and args is None and j == i:
            return None
        if not segs and args is None and not root:
            root = name
        else:
            segs.append((name, args))
        while j < n and t[j] in " \n\t\r":
            j += 1
        if j >= n:
            break
        step = 2 if t[j:j + 2] in ("->", "::", "?.", "&.", "!.") else 3 if t[j:j + 3] == "?->" else 1 if t[j] == "." else 0
        if not step:
            return None
        i = j + step
        while i < n and t[i] in " \n\t\r":
            i += 1
    return root, segs


class _Read:
    def __init__(self, lang: str, value=None, go: bool = False, said=None):
        self.lang, self.go = "js" if lang in _JS else lang, go
        self.value, self.left = value or (lambda name: None), _STEPS          # 이름 → 그 이름에 늘 들어 있는 글자
        self.said = said or (lambda name: [])                # 이름 → 그 이름에 들 수 있는 글자들을 모두 알 때 그 목록
        self.inner = []                                      # 뒤에 우리가 적은 도메인이 붙어, 서버 이름의 한 마디만 정하는 식

    def expr(self, t: str, first: bool) -> tuple[list, bool]:
        """(서버를 정하는 식들, 여기서 서버 이름이 끝났는가)"""
        self.left -= 1
        if self.left < 0:
            raise _Cut
        t = t.strip().rstrip(";").strip()
        for w in ("await ", "new ", "yield ", "(string)", "(String)", "return "):
            t = t.removeprefix(w).strip()
        while t[:1] == "(" and _end(t, 0) == len(t):
            t = t[1:-1].strip()
        if not t:
            return [], False
        if t[0] == "{" and _end(t, 0) == len(t) and self.lang == "js":
            return self.options(t)
        if ways := _branches(t, self.lang):
            if not self.go and _slashed(t) and any(w[:1] in ("'", '"', "`") and w[1:2] == "/" for w in ways):          # p.startsWith("/") ? p : "/" + p · ${p.startsWith("/") ? "" : "/"}
                return [], True
            got = [self.expr(w, first) for w in ways]
            return [x for h, _ in got for x in h], all(s for _, s in got)
        parts = _cuts(t, _dot if self.lang == "php" else _plus)
        if len(parts) > 1 and all(parts):
            return self.row([("x", p) for p in parts], first)
        if self.lang in ("python", "ruby"):                  # "%s/x" % base
            got = _cuts(t, lambda t, i: t[i] == "%" and t[i + 1:i + 2] != "=")
            if len(got) == 2 and (s := _text(got[0], self.lang)) is not None and len(s) == 1:
                rest = got[1]
                args = _cuts(rest[1:-1], _comma) if rest[:1] in ("(", "[") and _end(rest, 0) == len(rest) else [rest]
                return self.row(_marks(s[0][1], [a for a in args if a]), first)
        if (s := _text(t, self.lang)) is not None:
            return self.row(s, first)
        return self.call(t, first)

    def row(self, parts: list, first: bool) -> tuple[list, bool]:
        """차례로 이어 붙인 조각들"""
        got, led = [], False                                 # led: 앞에 이미 이 사이트의 주소가 왔다
        for at, (kind, s) in enumerate(parts):
            if kind != "s" and not self.go and at + 1 < len(parts) and (more := self.after(parts[at + 1:])) and all(map(_own_domain, more)):
                self.inner.append(s)
            if kind == "s":
                if s == "":
                    continue
                shut = self.shuts(s, first)
                first = first and self.go and s.strip().lower() in _LEADS
                led = self.go and not first
                if shut:
                    return got, True
                continue
            if (got or led) and _asked_path(s):              # 바탕 주소 + req.url: 받은 요청의 주소는 늘 "/" 로 시작한다
                return got, True
            h, shut = self.expr(s, first)
            lead, own = self.go and s.strip("'\" ").lower() in _LEADS, self.go and _own_site(s)
            got, first, led = got + h, first and (lead or own), self.go and not lead
            if shut:
                return got, True
        return got, False

    def after(self, parts: list) -> list:
        """이 뒤에 오는 것을 우리가 적어 두었으면 그 글자들: "." + domain → [".amazonaws.com.cn", ".amazonaws.com"]"""
        out = [""]
        for kind, s in parts[:4]:
            t = None if kind == "s" else _text(s.strip(), self.lang)
            ways = [s] if kind == "s" else [t[0][1]] if t and len(t) == 1 and t[0][0] == "s" else [] if t else self.said(s.strip())
            if not ways and t and t[0][0] == "s":            # f".{x}": 앞의 글자까지만 안다
                return [a + t[0][1] for a in out]
            if not ways:
                break
            out = [a + b for a in out for b in ways][:9]
            if all("/" in a for a in out):
                break
        return out if out != [""] else []

    def shuts(self, s: str, first: bool) -> bool:
        """이 글자까지 오면 서버 이름이 끝나는가"""
        if self.go and first:
            s = s.strip()
            for w in _LEADS:
                s = s[len(w):].lstrip() if s.lower().startswith(w) else s
            if s.lower().startswith("forward:"):             # 브라우저가 아니라 서버 안에서 넘긴다
                raise _Cut
            if s[:1] == "/" and s[1:2] in ("", "/", "\\"):
                s = s[2:]                                    # "/" 뒤에 붙는 값이 "/evil.com" 이면 "//evil.com"
            elif s[:1].isalnum() and ":" not in s and not any(w.startswith(s.lower()) for w in ("https", "ftp", "javascript", "data", "vbscript")):
                return True                                  # "list.do" + v: 이 화면에서 본 상대 주소
        if "://" in s:
            s = s.partition("://")[2]
        elif first and s.startswith("//"):
            s = s[2:]
        return any(c in s for c in "/?#")

    def options(self, t: str) -> tuple[list, bool]:
        """{ url, method, data } 에서는 주소를 적은 자리만 본다"""
        got, seen, shut = [], False, []
        for x in _cuts(t[1:-1], _comma):
            if not x:
                continue
            k, sep, v = x.partition(":")
            k = k.strip().strip("'\"")
            if x.startswith("..."):
                seen = True
                got.append(x[3:])
                shut.append(False)
            elif k.lower() in _URL_KEYS or self.go and k.lower() == "location":
                seen = True
                h, s = self.expr(v if sep else k, True)
                got += h
                shut.append(s)
        if "\0" in t and "://" not in t and not got:         # { url: "/x", 여기서 잘렸다: 뒤에 baseURL 이 있을 수 있다
            raise _Cut
        return (got, all(shut)) if seen else ([t], False)

    def call(self, t: str, first: bool) -> tuple[list, bool]:
        """글자도 이어 붙인 것도 아닌 식: 이름, 필드, 부르기"""
        if t[0] == "[" and (e := _end(t, 0)) and t[e:e + 6] == ".join(" and _end(t, e + 5) == len(t):               # [base, "x", id].join("/")
            return self.joins(t[e + 6:-1].strip(), _cuts(t[1:e - 1], _comma), first)
        if self.go and _own_site(t):
            return [], False
        got = _chain(t)
        if got is None:
            return [t], False
        root, segs = got
        if self.go and any(a and (low := n.lower().replace("_", "")) and (low in _ROUTES or self.lang == "ruby" and n.endswith(("_path", "_url"))) for n, a in segs):
            return [], True                                  # url_for("item", id=v) · route("item", v) · item_path(v)
        if not any(a is not None for _, a in segs):
            v = self.value(t)
            return (([], self.shuts(v, first)) if isinstance(v, str) else ([t], False))
        lit = root if root[:1] in ("'", '"', "`") else ""
        space = bool(lit) or not root or root[:1].isupper() or root.lower() in _SPACES and bool(segs[0][1]) and (segs[0][0].lower() not in _PATHS or segs[0][0].lower() == "joinpath")
        out, shut = [] if space else [root + ("." + segs[0][0] if segs[0][1] is None else "")], False
        if lit and segs[0][0].lower() not in ("format", "formatted", "join"):
            out, shut = self.expr(lit, first)
        for name, args in segs:
            low = name.lower().replace("_", "")
            if args is None or low in ("tostring", "tourl", "string", "tos") and not args or low in _PATHS and low not in ("tostring", "string", "tourl") and not (low == "joinpath" and space):
                continue
            if low in ("sprintf", "format", "formatted") and args:
                rest = args if lit else args[1:]
                s = _text(lit or args[0], self.lang)
                if s is not None and len(s) == 1:
                    h, k = self.row(_marks(s[0][1], rest), first)
                    out, shut = out + h, shut or k
                    continue
                return [t], False
            if low == "concat" and args:                     # base.concat("/x/", id)
                h, k = self.row([("x", a) for a in args], first and not out)
                out, shut = out + ([] if shut else h), shut or k
            elif low == "join" and lit and len(args) == 1 and args[0][:1] in ("[", "(") and _end(args[0], 0) == len(args[0]):              # "/".join([base, "x", id])
                return self.joins(lit, _cuts(args[0][1:-1], _comma), first)
            elif low in ("replace", "replaceall", "gsub", "sub") and lit and len(args) == 2 and (s := _text(lit, self.lang)) and (p := _text(args[0], self.lang)) and len(s) == len(p) == 1 and p[0][1]:
                at = s[0][1].find(p[0][1])                   # "https://h/x/{id}".replace("{id}", id)
                out, shut = ([], True) if at < 0 or self.shuts(s[0][1][:at], first) else (out + args[1:], False)
            elif low in ("urljoin", "resolve", "joinpath", "url", "uri", "request") and len(args) > 1:
                h, k = self.joined(low, args)
                out, shut = out + h, shut or k
            elif low == "copywith" or name == "_replace" and self.lang == "python":
                out += [x for a in args for k, eq, v in [a.partition("=")] if k.strip() in _NAMED or not eq for x in self.expr(v or a, False)[0]]
            elif low in ("addquerystring", "urlconcat", "addqueryparams") and args:          # QueryHelpers.AddQueryString(url, "q", q)
                h, k = self.expr(args[0], first)
                out, shut = out + h, shut or k
            elif low in _MAKES and not args and (not space or low[:2] == "to"):          # url.toHttpUrl()
                continue
            elif low in _HOSTS and not (space and low == "uri"):
                out += [x for a in args for x in self.expr(a, False)[0]]
            elif low in _MAKES and len(args) == 1 and space:
                h, k = self.expr(args[0], first)
                out, shut = out + h, shut or k
            else:
                return [t], False
        return out, shut

    def joins(self, sep: str, items: list, first: bool) -> tuple[list, bool]:
        return self.row([x for i, a in enumerate(items) if a for x in ([("x", sep)] if i else []) + [("x", a)]], first)

    def joined(self, low: str, args: list) -> tuple[list, bool]:
        """바탕 주소와 이어 붙일 주소. 뒤의 것이 '/…' 로 시작하는 글이면 서버는 바탕이 정하고, 아니면(값이 "https://evil" 이면) 뒤의 것이 이긴다"""
        if low == "request":                                 # new Request(url, init)
            return self.expr(args[0], True)
        base, rel = (args[1], args[0]) if self.lang == "js" and low == "url" else (args[0], args[1])
        if low == "joinpath" or self.lang == "go":
            return self.expr(base, True)
        s = _text(rel, self.lang)
        if s is None:
            parts = _cuts(rel, _dot if self.lang == "php" else _plus)
            s = _text(parts[0], self.lang) if len(parts) > 1 else None
        lead = next((x for x in s or () if x != ("s", "")), None)
        fixed = lead is not None and lead[0] == "s" and "://" not in lead[1] and not lead[1].startswith("//") and (lead[1][:1] in "/?#." and lead[1] != "/" or "/" in lead[1][1:])
        h, k = self.expr(base, True)
        if self.go:
            h = [x for x in h if not _asked_path(x)]          # new URL("/login", request.url)
        if fixed:
            return h, True
        h2, k2 = self.expr(rel, True)
        return h + h2, k2 and "://" in rel


def _own_site(t: str) -> bool:
    """브라우저를 이 사이트 안에 두는 앞부분인가: request.getContextPath() · window.location.origin · 요청의 Host 머리글(남의 브라우저가 보내는 것은 바꿀 수 없다)"""
    s = _plain(t).lower().replace("_", "").replace('"', "'")
    for w in (".tostring()", ".split('#')[0]", ".split('?')[0]"):
        s = s.removesuffix(w)
    if s.endswith((".getcontextpath()", ".contextpath")) or s in ("server['httphost']", "server['servername']", "server['requestscheme']", "server['serverport']"):
        return True
    if s.removeprefix("window.").removeprefix("document.") in ("location", "location.origin", "location.href", "location.pathname", "location.host", "location.hostname", "location.protocol"):
        return True
    a, _, b = s.partition(".")
    b = b.removeprefix("headers.").removeprefix("request.")
    return a in ("req", "request", "r", "c", "ctx", "context") and (b in _MINE or b in ("url.origin", "url.host", "url.scheme", "nexturl.origin"))


def _asked_path(t: str) -> bool:
    """받은 요청의 주소 글자인가: req.url · c.Request.URL.Path · request.getRequestURI()"""
    *a, b = _plain(t.lower()).replace("()", "").replace("_", "").split(".")
    return bool(a) and a[0] in ("req", "request", "r", "c", "ctx", "context") and not {"query", "params", "param", "body", "form", "args", "headers", "cookies", "get", "post"}.intersection(a) and (b in ("url", "originalurl", "path", "fullpath", "rawpath", "getrequesturi", "getpathinfo", "getservletpath", "requesturi", "pathinfo")
                                                                                   or b in ("string", "escapedpath") and a[-1] == "url")


def member(text: str, key: str) -> str | None:
    """값을 한꺼번에 적은 객체에서 그 이름에 넣은 식: &Req{Method: m, URL: base + p} 의 URL → "base + p". 알 수 없으면 None"""
    t = text.strip().lstrip("&").removeprefix("new ").strip()
    i = t.find("{")
    if i < 0 or not all(c.isalnum() or c in "_.<>[]* " for c in t[:i]):
        return None
    try:
        t = t if t.count("{") == t.count("}") else _mend(t)[0]
        for x in _cuts(t[i + 1:_end(t, i) - 1], _comma) if _end(t, i) == len(t) else ():
            at = next((n for n, c in enumerate(x) if c in ":="), len(x))
            if x[:at].strip().strip("'\"").lower() == key.lower():
                x = x[at + 1:].strip() or x.strip()
                return None if "\0" in x else x
    except (_Cut, IndexError, RecursionError):
        pass
    return None


def _mend(t: str) -> list:
    """길어서 뒤가 잘린 글에 닫는 글자를 붙인 것들. 잘린 자리에는 표시(\\0)를 남긴다"""
    stack, i = [], 0
    while i < len(t):
        c, top = t[i], stack[-1] if stack else ""
        if top in ("'", '"', "`"):
            if c == "\\":
                i += 1
            elif c == top:
                stack.pop()
            elif top == "`" and t[i:i + 2] == "${":
                stack.append("}")
                i += 1
        elif c in "\"'`":
            stack.append(c)
        elif c in _OPEN:
            stack.append(_SHUT[_OPEN.index(c)])
        elif c in _SHUT and (not stack or stack.pop() != c):
            raise _Cut
        i += 1
    if not stack:
        raise _Cut
    shut = "".join(reversed(stack))
    if stack[-1] not in "'\"`" and t.rstrip()[-1:] in ("'", '"', "`"):         # 글자 한 덩어리가 끝난 바로 뒤에서 잘렸다. 인자가 더 있었을 수도 있다: new URL(`/a/${id}`, base)
        return [t + ",\0" + shut, t + shut]
    return [t + "\0" + shut]


def read(text: str, lang: str, value=None, go: bool = False) -> tuple[list, bool, bool] | None:
    """(서버를 정하는 식들, 서버 이름이 이 식에서 끝났는가, 뒤가 잘린 글인가). 읽지 못하면 None"""
    text = text or ""
    try:
        return *_Read(lang, value, go).expr(text, True), len(text) in (150, 300)
    except (_Cut, IndexError, RecursionError):
        pass
    try:                                                     # 잘린 글이라도 서버 이름이 그 앞에서 끝났으면 된다
        for n, whole in enumerate(_mend(text)):
            got, end = _Read(lang, value, go).expr(whole, True)
            if end and not any("\0" in h for h in got) and (got or not n):
                return got, end, True
    except (_Cut, IndexError, RecursionError):
        pass
    return None


_SHARED = frozenset(("co", "com", "or", "ne", "go", "ac", "net", "org", "gov", "edu", "re", "pe", "gob", "gouv", "mil", "nom", "ltd", "plc", "me", "asn", "id"))


def _own_domain(s: str) -> bool:
    """뒤에 붙은 글이 도메인을 정해 주는가: .amazonaws.com · .example.co.kr/x. ".com" 이나 ".co.kr" 앞은 누구나 살 수 있는 이름이다"""
    if s[:1] != ".":
        return False
    end = min((i for i in map(s.find, "/?#:") if i > 0), default=len(s))
    parts = s[1:end].split(".")
    if len(parts) < 2 or not all(p and p.replace("-", "a").isalnum() and p.isascii() for p in parts):
        return False
    return len(parts) > 2 or not (parts[0].lower() in _SHARED and len(parts[1]) == 2)


def choices(text: str, lang: str) -> list:
    """적어 둔 글자 하나이거나 그 가운데서 고르는 식이면 그 글자들: cn ? "a.com.cn" : "a.com" → ["a.com.cn", "a.com"]"""
    lang = "js" if lang in _JS else lang
    try:
        ways = _branches(text.strip().rstrip(";").strip(), lang) or [text.strip().rstrip(";").strip()]
        got = [_text(w.strip(), lang) for w in ways]
    except (IndexError, RecursionError):
        return []
    return [g[0][1] for g in got] if all(g and len(g) == 1 and g[0][0] == "s" for g in got) else []


def labels(text: str, lang: str, value=None, said=None) -> list:
    """서버를 정하는 식들 가운데 서버 이름의 한 마디만 정하는 것: "https://api." + region + ".example.com" → ["region"]"""
    try:
        r = _Read(lang, value, said=said)
        got, _shut = r.expr(text or "", True)
    except (_Cut, IndexError, RecursionError):
        return []
    return [x for x in dict.fromkeys(r.inner) if got.count(x) == r.inner.count(x)]


def heads(text: str, lang: str, value=None, go: bool = False) -> list | None:
    """주소를 적은 식에서 어느 서버로 갈지를 정하는 식들. 빈 목록이면 정해져 있다. 읽지 못하면 None"""
    got = read(text, lang, value, go)
    return None if got is None else got[0]


def shut(text: str, lang: str, value=None, go: bool = False) -> bool:
    """이 식까지로 서버 이름이 끝났는가. 뒤에 무엇을 붙여도 서버는 바뀌지 않는다"""
    got = read(text, lang, value, go)
    return bool(got and got[1])


def built(text: str) -> bool:
    """주소 객체를 만드는 식인가. 여기에 덧붙이는 것(searchParams.append)은 질의일 뿐이다"""
    s = "".join(text.split()[:3])
    return s.startswith(("newURL(", "URL(", "newURLSearchParams(", "URLSearchParams(", "newUri", "newURI", "Uri", "URI", "HttpUrl", "httpx.URL(", "url.parse(", "newHttpUrl", "ServletUriComponentsBuilder", "urlparse(", "urlsplit(", "list(urlparse(", "list(urlsplit(", "furl("))


_OURS = ("base", "endpoint", "api", "config", "cfg", "settings", "env", "origin", "gateway", "domain", "root", "prefix", "server", "service")


def ours(t: str) -> bool:
    """이름으로 보아 우리가 정해 둔 주소인가 (보낸 값이 닿는 것을 확인하지 못했을 때만 묻는다)"""
    s = _plain(t)
    return s.startswith(("this.", "self.")) or s.isupper() or any(w in s.lower() for w in _OURS)


def _plain(s: str) -> str:
    """이름을 견주기 좋게: $this->a → this.a · self.a → this.a"""
    s = "".join(s.split()).replace("?->", ".").replace("->", ".").replace("?.", ".").replace("::", ".").replace("$", "").replace("@", "")
    return s


_CHOPS = frozenset(("substring", "substr", "slice", "subsequence", "drop", "removeprefix", "skip"))


_READS = frozenset(("host", "path", "query", "protocol", "port", "defaultport", "file", "ref", "authority", "userinfo", "touri", "tostring", "toexternalform", "equals", "samefile", "hashcode"))


def _reads(text: str, i: int) -> bool:
    """이 자리에서 이어지는 것이 주소를 나눠 읽는 것뿐인가: .getHost() · .host · == null"""
    t = text[i:i + 60].lstrip()
    if t.startswith((".", "?.", "!!.")):
        name = re.match(r"\w*", t.lstrip("?!.")).group(0).lower()
        return name in _READS or name.removeprefix("get") in _READS
    return t.startswith(("==", "!=")) and t[2:].lstrip("=").lstrip().startswith("null")


def only_read(lines: list, fn: dict, call: dict) -> bool:
    """new URL(x) 를 만들어 이름 · 경로만 읽고 접속하지 않는가: new URL(x).getHost() · URL u = new URL(x); u.getPath() · 맞는 주소인지 보려고 만들어만 본 것"""
    at = [m.start() for m in re.finditer(r"\bURL\(", lines[call["line"] - 1])] if call["line"] <= len(lines) else []
    if len(at) != 1:
        return False
    text, i = "\n".join(lines[call["line"] - 1:fn.get("end_line") or call["line"]]), at[0]
    j = close(text, i + 3)
    if j <= i or j >= len(text) - 1:
        return False
    left = text[:i].rstrip().removesuffix("new").rstrip().removesuffix("java.net.").rstrip().removesuffix("new").rstrip()
    if text[j + 1:].lstrip()[:1] in (".", "?", "!"):
        return _reads(text, j + 1)
    if not left or left[-1:] in ("{", "}", ";"):             # 만들어 보기만 한다: 틀린 주소면 예외가 난다
        return text[j + 1:].lstrip()[:1] == ";"
    if left[-1:] != "=" or left[-2:-1] in ("=", "!", "+"):
        return False
    name = left[:-1].split(":")[0].split()[-1:]
    if not name or not name[0].isidentifier() or not (fn.get("local_types") or {}).get(name[0]):
        return False
    rest = text[j + 1:]
    at = [m.end() for m in re.finditer(r"\b" + re.escape(name[0]) + r"\b", rest) if rest[:m.start()].rstrip()[-1:] != "."]
    return all(_reads(rest, k) for k in at)


def chopped(name: str, text: str) -> bool:
    """이 이름의 글에서 앞을 잘라 낸 식인가: v[4:-17] · v.substring(4) · substr($v, 4). 앞에 무엇을 적어 두었든 더는 앞에 없다"""
    n, t = _plain(name), _plain(text)
    i = t.find(n) if n else -1
    while i >= 0:
        head, rest, at = t[:i].lower(), "" if t[i - 1:i].isalnum() or t[i - 1:i] == "_" else t[i + len(n):], ""
        if rest.startswith("[") and rest[1:2] not in ("'", '"'):
            inside = rest[1:].split("]", 1)[0]
            at = next((inside.split(x, 1)[0] for x in ("..", ":") if x in inside), "")
        elif rest.startswith("."):
            word, _, args = rest[1:].partition("(")
            at = args.split(",")[0].split(")")[0] if word.lower() in _CHOPS else ""
        elif rest.startswith(",") and head.endswith(("substr(", "substring(")):
            at = rest[1:].split(",")[0].split(")")[0]
        if at not in ("", "0"):
            return True
        i = t.find(n, i + 1)
    return False


def named(name: str, text: str) -> bool:
    """이 글에 그 이름이 나오는가. "()f" 는 f(…) 를 부르는 것"""
    call, n, t = name.startswith("()"), _plain(name.removeprefix("()")), _plain(text)
    for x in {n, n.replace("this.", "self.", 1) if n.startswith("this.") else n, n.replace("this.", "", 1) if n.startswith("this.") else n}:
        i = t.find(x) if x else -1
        while i >= 0:
            a, b = t[i - 1:i] if x[0] != "." else "", t[i + len(x):i + len(x) + 1] if x[-1] != "(" else ""          # 외부입력은 ".getParameter(" 처럼 앞뒤가 잘린 이름일 수 있다
            if not (a.isalnum() or a == "_") and not (b.isalnum() or b == "_") and (not call or b == "("):
                return True
            i = t.find(x, i + 1)
    return False
