"""식의 글에서 '무엇의 무엇을 읽는가' 를 뽑는다: req.getOrder().getId() → req 의 order.id, data["order_id"] → data 의 order_id, c.Query("no") → 요청의 no.

정규식 대신 글자를 앞에서부터 한 번 읽는다. 문자열 안은 건너뛰되, 끼워 넣은 식(${…}, #{…}, f"{…}", "$name")은 읽는다.
"""
from __future__ import annotations

# 이름을 문자열로 받아 값을 주는 메서드: param.get("orderNo"), params.fetch(:id), json.GetProperty("id")
_BY_NAME = {"get", "getOrDefault", "getString", "getLong", "getInt", "getInteger", "getFirst", "getAsString", "getAsLong", "getAsInt", "getParameter", "getParameterValues", "getHeader", "getProperty", "opt", "optString",
            "optLong", "optInt", "path", "at", "fetch", "require", "dig", "input", "post", "query", "json", "string", "integer", "header", "cookie", "param", "queryParam", "queryParams", "formParam", "pathParam",
            "pathVariable", "getlist", "pop", "GetValue", "TryGetValue", "GetString", "GetInt32", "GetProperty", "Query", "DefaultQuery", "Param", "Params", "PostForm", "DefaultPostForm", "FormValue", "PostFormValue",
            "PathValue", "GetHeader", "QueryParam", "Cookie", "Cookies", "Get", "GetInt", "GetInt64", "GetUint", "MustGet", "safeGet", "containsKey", "has", "valid", "getPost", "getGet", "getVar", "getPostGet", "getGetPost",
            "getCookie", "getParam", "getHeaderLine", "get_header", "get_request_header", "get_post", "post_get", "server",
            "getAttribute", "GetString", "Locals", "get_cookie", "get_argument", "get_query_argument", "get_body_argument"}
# 값을 바꾸지 않고 모양만 바꾸는 것
_SAME = {"toString", "ToString", "trim", "strip", "Trim", "toLong", "toInt", "toLongOrNull", "toIntOrNull", "to_i", "to_s", "to_str", "longValue", "intValue", "orElseThrow", "orElse", "get", "dict",
         "model_dump", "copy", "toUpperCase", "toLowerCase", "lower", "upper", "first", "asText", "asLong", "asInt", "presence", "replace", "replaceAll", "replaceFirst", "Replace", "gsub", "Value", "value", "to_h", "to_unsafe_h", "permit", "squish", "valueOf", "int", "toObject"}
_Q = "\"'`"


def _word(text: str, i: int) -> int:
    n = len(text)
    while i < n and (text[i].isalnum() or text[i] == "_"):
        i += 1
    return i


def closing(text: str, i: int) -> int:
    """text[i] 의 여는 괄호에 맞는 닫는 괄호 자리 (없으면 끝)"""
    d, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch in _Q:
            i = _string_end(text, i)
            continue
        d += (ch in "([{") - (ch in ")]}")
        if d == 0:
            return i
        i += 1
    return n


def shut(lines: list, i: int, most: int = 60) -> tuple | None:
    """lines[0][i] 의 여는 괄호가 여러 줄에 걸쳐 있을 때 닫히는 자리 → (몇째 줄, 그 줄의 자리). 줄 끝의 주석은 건너뛴다"""
    d = 0
    for k, l in enumerate(lines[:most]):
        j, n = i if k == 0 else 0, len(l)
        while j < n:
            ch = l[j]
            if ch in _Q:
                j = _string_end(l, j)
                continue
            if l.startswith("//", j) or ch == "#" and not l.startswith("#[", j):
                break
            d += (ch in "([{") - (ch in ")]}")
            if d == 0:
                return k, j
            j += 1
    return None


def _string_end(text: str, i: int) -> int:
    """text[i] 의 따옴표로 시작한 문자열이 끝난 다음 자리"""
    q, i, n = text[i], i + 1, len(text)
    while i < n and text[i] != q:
        i += 2 if text[i] == "\\" else 1
    return i + 1


def _literal(text: str, i: int) -> tuple:
    """text[i] 부터 문자열이나 루비 심볼이 오면 (값, 다음 자리), 아니면 ("", i)"""
    n = len(text)
    while i < n and text[i] == " ":
        i += 1
    if i < n and text[i] in _Q:
        e = _string_end(text, i)
        return text[i + 1:e - 1], e
    if i + 1 < n and text[i] == ":" and (text[i + 1].isalpha() or text[i + 1] == "_"):
        e = _word(text, i + 1)
        return text[i + 1:e], e
    return "", i


def _moved(got: list, by: int) -> list:
    return [(r, m, at + by) for r, m, at in got]


def chains(text: str, deep: int = 0) -> list:
    """→ [(변수, [(속성, 읽은 방법), …], 시작 자리)]. 읽은 방법: "." · "[" · 메서드 이름. 뒤에 다른 메서드가 붙어 값이 달라지면 마지막에 (이름, "()") 가 붙는다"""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch in _Q:
            e = _string_end(text, i)
            if deep < 3:
                out += _moved(_inside(text[i + 1:e - 1], text[max(0, i - 2):i], ch, deep), i + 1)
            i = e
            continue
        if not (ch.isalpha() or ch in "_$@"):
            i += 1
            continue
        j = _word(text, i + (ch in "$@"))
        dollar = ch == "$"                                   # PHP: "… id = " . $uid 의 점은 이어 붙이기다
        while text[i:i + 1] in ("$", "@"):
            i += 1
        name, back = text[i:j], text[:i].rstrip("$@ ")
        if not name or back.endswith((".", "->", "::")) and not back.endswith("...") and not dollar or i and text[i - 1].isdigit():
            i = max(j, i + 1)
            continue
        mem, k = [], j
        if text[j:j + 2] == "()":                            # cookies().get("role")
            name, k = name + "()", j + 2
        while k < n:
            while text[k:k + 2] == "!!" or text[k:k + 2] in ("?.", "?[", "!.", "![") or text.startswith("?->", k):
                k += 2 if text[k:k + 2] == "!!" else 1
            if text[k:k + 1] == "[":
                lit, e = _literal(text, k + 1)
                if not lit or text[e:e + 1] != "]":
                    break
                mem.append((lit, "["))
                k = e + 1
                continue
            step = 1 if text[k:k + 1] == "." and text[k:k + 2] != ".." else 2 if text[k:k + 2] == "->" else 0
            e = _word(text, k + step) if step else k
            m = text[k + step:e]
            if not m or m[0].isdigit():
                break
            if text[e:e + 1] in ("!", "?") and text[e + 1:e + 2] == "(":           # 루비 find_by!(…)
                mem.append((m, "()"))
                break
            if text[e:e + 1] != "(":
                mem.append((m, "."))
                k = e
                continue
            end = closing(text, e)
            lit, _p = _literal(text, e + 1)
            if lit and m in _BY_NAME:
                mem.append((lit, m))
                if deep < 3 and text[_p:end].strip(", "):    # app.post("/x", (req, res) => { … }), param.getOrDefault("a", req.getB())
                    out += _moved(chains(text[_p:end], deep + 1), _p)
            elif m[:3] == "get" and m[3:4].isupper() and not text[e + 1:end].strip():
                mem.append((m[3].lower() + m[4:], "."))
            elif not text[e + 1:end].strip():
                if m not in _SAME:
                    mem.append((m, "()"))                    # 레코드의 docId() 이거나 값이 달라지는 부르기
            elif m in _SAME and deep < 3:                    # x.orElse(y), Long.valueOf(y): 인자도 읽는다
                out += _moved(chains(text[e + 1:end], deep + 1), e + 1)
            else:
                mem.append((m, "()"))
                k = e
                break
            k = end + 1
        out.append((name, mem, i))
        i = max(k, j)
    return out


def _inside(s: str, before: str, q: str, deep: int) -> list:
    """문자열에 끼워 넣은 식"""
    out, i, n = [], 0, len(s)
    brace = before[-1:] in ("f", "F", "$") or before[-2:-1] in ("f", "F", "$") and before[-1:] in ("r", "R", "@")
    while i < n:
        if s[i] == "\\":
            i += 2
            continue
        two = s[i:i + 2]
        if two in ("${", "#{", "{$") or brace and s[i] == "{" and two != "{{":
            a = i + 1 + (two in ("${", "#{"))
            e = closing(s, a - 1)
            out += _moved(chains(s[a:e], deep + 1), a)
            i = e + 1
            continue
        if s[i] == "$" and q == "\"" and s[i + 1:i + 2].isalpha():                    # Kotlin · PHP 의 "$name"
            e = _word(s, i + 1)
            out.append((s[i + 1:e], [], i))
            i = e
            continue
        i += 1
    return out


_WHERE = {"_get": "get", "_post": "post", "_request": "request", "_cookie": "cookie", "json": "body", "get_json": "body", "data": "body", "values": "query/form", "input": "query/form",
          "query": "query", "queryparam": "query", "queryparams": "query", "defaultquery": "query", "queryparameters": "query", "args": "query", "querystring": "query", "searchparams": "query",
          "form": "form", "formdata": "form", "formvalue": "form", "postformvalue": "form", "postform": "form", "defaultpostform": "form", "formparam": "form", "formparameters": "form", "receiveparameters": "form",
          "headers": "header", "header": "header", "getheader": "header", "cookies": "cookie", "cookie": "cookie", "body": "body", "getparameter": "query/form", "parameters": "query/form",
          "all": "body", "validate": "body", "validated": "body", "only": "body", "except": "body", "safe": "body", "readfromjsonasync": "body", "receive": "body", "inputstream": "body", "reader": "body",
          "param": "path", "params": "path", "pathvalue": "path", "pathparam": "path", "pathvariable": "path", "routevalues": "path", "pathparameters": "path",
          "querystringparameters": "query", "multivaluequerystringparameters": "query", "multivalueheaders": "header", "httpheaders": "header", "requestheaders": "header", "getallheaders": "header",
          "apache_request_headers": "header", "getheaderline": "header", "get_header": "header", "get_request_header": "header", "getcookie": "cookie", "getparam": "query/form", "getpost": "form", "getget": "query",
          "getvar": "query/form", "getpostget": "query/form", "getgetpost": "query/form", "get_post": "query/form", "post_get": "query/form", "parsedbody": "body", "cookieparams": "cookie",
          "get_cookie": "cookie", "get_argument": "query/form", "get_query_argument": "query", "get_body_argument": "form", "meta": "meta", "environ": "meta", "env": "meta", "_server": "meta", "server": "meta"}
_ROOTS = {"java": ("request", "req", "httpServletRequest", "httpRequest", "ctx", "headers", "httpHeaders", "requestHeaders"), "python": ("request", "event"),
          "php": ("_GET", "_POST", "_REQUEST", "_COOKIE", "_SERVER", "request", "req", "request()", "getallheaders()", "apache_request_headers()"),
          "go": ("c", "ctx", "context", "r", "req", "request", "gc", "ec"), "csharp": ("Request", "HttpContext", "context", "httpContext", "req", "request"), "ruby": ("params", "cookies", "request", "env"),
          "kotlin": ("request", "req", "call", "ctx", "context", "httpServletRequest", "httpRequest", "serverRequest", "headers", "httpHeaders", "requestHeaders"),
          "js": ("req", "request", "ctx", "c", "context", "cookies()", "headers()", "searchParams", "url", "event")}
_HINT = {k: (*{w.lower().rstrip("()") for w in v}, *{"python": ("self.kwargs", "self.get_"), "php": ("$this->input",)}.get(k, ())) for k, v in _ROOTS.items()}
# 요청을 들고 있는 것: self.request, exchange.getRequest(), filterContext.HttpContext.Request, Yii::$app->request
_HELD = ("request", "req", "httprequest", "httpservletrequest", "serverrequest")
_EVENT = ("headers", "body", "querystringparameters", "pathparameters", "multivalueheaders", "multivaluequerystringparameters")


def family(lang: str) -> str:
    return "js" if lang in ("javascript", "typescript", "tsx") else lang


def asked(root: str, mem: list, lang: str, header_get: bool = False) -> tuple:
    """요청에서 이름으로 읽은 값인가 → ([이름, 안쪽 이름 …], 어디에서). 요청을 통째로 가리키면 ([], 어디에서), 요청이 아니면 ([], "")"""
    held = False
    if root not in (_ROOTS.get(lang) or ()):
        at = next((i for i, (m, via) in enumerate(mem[:3]) if via in (".", "[") and m.lower() in _HELD and (lang != "js" or root in ("this", "self") or i) or
                   i == 0 and root == "this" and (lang == "js" and m == "ctx" or lang == "php" and m == "input")), None)
        if at is None:
            if lang == "python" and root == "self" and mem:  # 장고 뷰의 self.kwargs["pk"], 토네이도의 self.get_argument("id")
                if mem[0] == ("kwargs", "."):
                    return ([mem[1][0]], "path") if len(mem) > 1 else ([], "")
                if mem[0][1].startswith("get_"):
                    return [mem[0][0]], _WHERE.get(mem[0][1], "")
            return [], ""
        root, mem, held = "ctx" if mem[at][0] == "ctx" else "Request" if lang == "csharp" else "request", mem[at + 1:], True
    if lang == "ruby" and root == "request" and mem and mem[0] == ("params", "."):
        root, mem = "params", mem[1:]
    if lang == "ruby" and root in ("params", "cookies"):     # cookies.signed[:x] 는 손님이 고칠 수 없다
        names = [m for m, via in mem if via in ("[", "fetch", "require", "dig")]
        if root == "cookies":
            return (names, "cookie") if mem and mem[0][1] in ("[", "fetch") else ([], "")
        return names[len(names) == 1 and mem[0][1] == "require":], "query/form"
    where = _WHERE.get(root.lower().rstrip("()"), "")
    for i, (m, via) in enumerate(mem):
        rest = [x for x, v in mem[i + 1:] if v != "()"]
        w = "" if via in (".", "[", "()") or where else {"get": "query/form", "post": "form"}.get(via) if lang == "php" else _WHERE.get(via.lower())
        w = w or not where and lang == "php" and _WHERE.get(via.lower())
        if "meta" in (w, where) and via not in (".", "()"):  # request.META["HTTP_X_ROLE"], $_SERVER["HTTP_X_ROLE"]: 나머지는 서버가 채운다
            return ([m], "header") if m.startswith("HTTP_") else ([], "")
        if w:                                                # c.Query("no"): 읽는 메서드가 곧 자리다
            return [m] + rest, w
        if root == "event" and not where and m.lower() in _EVENT:
            where = _WHERE[m.lower()]                        # 람다: event["headers"].get("x-role")
            continue
        if via == "[" and not where and lang == "csharp" and (mem[i - 1][0] if i else root) == "Request":
            return [m] + rest, "query/form"
        if via in (".", "()") and not where:
            if m.lower() in ("signedcookies", "session", "user", "state", "auth"):
                return [], ""
            where = {"GET": "query", "POST": "form"}.get(m) or _WHERE.get(m.lower()) or where
            if not where and lang == "php" and root in ("request", "req") and via == ".":          # $request->order_id
                return [m] + rest, "query/form"
            continue
        if via == "()":
            continue
        if via == "valid" and not where:                     # Hono: c.req.valid("json").id
            where = _WHERE.get(m) or "body"
            continue
        if where:                                            # Request.Query["no"], r.URL.Query().Get("no"), req.body.no
            return [m] + rest, where
        if header_get and via == "Get" or lang == "js" and via in ("get", "header") and root in ("req", "request") and not held:
            return [m], "header"
        break
    return [], where


def at(s: str, w: str, start: int = 0) -> int:
    """낱말로 나오는 자리 (없으면 -1)"""
    i = s.find(w, start)
    while i >= 0:
        a, b = s[i - 1:i], s[i + len(w):i + len(w) + 1]
        if not (a.isalnum() or a == "_") and not (b.isalnum() or b == "_"):
            return i
        i = s.find(w, i + 1)
    return -1


def has(s: str, w: str) -> bool:
    return at(s, w) >= 0


def mask(s: str, words) -> str:
    """그 낱말들을 가린 글"""
    for w in words:
        i = at(s, w)
        while i >= 0:
            s = s[:i] + "_" + s[i + len(w):]
            i = at(s, w, i + 1)
    return s


def wire_header(name: str) -> str:
    """HTTP_X_USER_ROLE → X-User-Role: 서버가 바꿔 부른 이름을 보낼 때의 이름으로"""
    return "-".join(p.capitalize() for p in name[5:].split("_")) if name.startswith("HTTP_") else name


def pulled(text: str) -> list:
    """const { orderId, memo: m = "" } = req.body → [(orderId, body, 자리), (memo, body, 자리)]. 여러 줄에 걸쳐 적은 것도 읽는다"""
    out, i = [], text.find("}")
    while i >= 0:
        rest = text[i + 1:i + 160].lstrip()
        if rest[:1] == "=" and rest[1:2] not in ("=", ">"):
            rhs = rest[1:].split(";")[0].split("\n")[0].strip()
            rhs = rhs.replace("(await headers())", "headers()").replace("(await cookies())", "cookies()").removeprefix("await ").lstrip("( ")
            got = chains(rhs)[:1]
            path, where = asked(got[0][0], got[0][1], "js") if got and not got[0][2] else ([], "")
            if where:
                a, d = i, 0
                while a >= 0:
                    d += (text[a] == "}") - (text[a] == "{")
                    if not d:
                        break
                    a -= 1
                d, at = 0, a + 1
                for k in range(a + 1, i + 1):
                    d += (text[k] in "{[(") - (text[k] in "}])" and k < i)
                    if k == i or text[k] == "," and not d:
                        nm = text[at:k].strip().split(":")[0].split("=")[0].strip().strip("\"'")
                        if nm and nm.replace("_", "a").replace("-", "a").replace("$", "a").isalnum():
                            out.append((nm, where, at))
                        at = k + 1
        i = text.find("}", i + 1)
    return out


def named(line: str, lang: str, header_get: bool = False) -> list:
    """요청에서 이름으로 값을 읽는 자리 → [(이름, 어디에서)]. header_get: c.Get("X") 가 헤더인 틀(fiber)인가"""
    lang = family(lang)
    low = line.lower()
    if not any(w in low for w in _HINT.get(lang) or ()):
        return []
    if lang == "js":
        line = line.replace("(await headers())", "headers()").replace("(await cookies())", "cookies()")
    out = []
    for root, mem, _i in chains(line):
        path, where = asked(root, mem, lang, header_get)
        if path and where:
            out.append((path[-1] if lang == "ruby" else path[0], where))
    return out
