"""식의 글에서 '무엇의 무엇을 읽는가' 를 뽑는다: req.getOrder().getId() → req 의 order.id, data["order_id"] → data 의 order_id, c.Query("no") → 요청의 no.

정규식 대신 글자를 앞에서부터 한 번 읽는다. 문자열 안은 건너뛰되, 끼워 넣은 식(${…}, #{…}, f"{…}", "$name")은 읽는다.
"""
from __future__ import annotations

# 이름을 문자열로 받아 값을 주는 메서드: param.get("orderNo"), params.fetch(:id), json.GetProperty("id")
_BY_NAME = {"get", "getOrDefault", "getString", "getLong", "getInt", "getInteger", "getFirst", "getAsString", "getAsLong", "getAsInt", "getParameter", "getParameterValues", "getHeader", "getProperty", "opt", "optString",
            "RequireString", "RequireInt", "RequireFloat", "RequireBool",                   # MCP 도구 (mcp-go)
            "optLong", "optInt", "path", "at", "fetch", "require", "dig", "input", "post", "query", "json", "string", "integer", "header", "cookie", "param", "queryParam", "queryParams", "formParam", "pathParam",
            "pathVariable", "getlist", "pop", "GetValue", "TryGetValue", "GetString", "GetInt32", "GetProperty", "Query", "DefaultQuery", "Param", "Params", "PostForm", "DefaultPostForm", "FormValue", "PostFormValue",
            "PathValue", "ByName", "GetHeader", "QueryParam", "Cookie", "Cookies", "Get", "GetInt", "GetInt64", "GetUint", "MustGet", "safeGet", "containsKey", "has", "valid", "getPost", "getGet", "getVar", "getPostGet", "getGetPost",
            "getCookie", "getParam", "getHeaderLine", "get_header", "get_request_header", "get_post", "post_get", "server",
            "getAttribute", "GetString", "Locals", "get_cookie", "get_argument", "get_query_argument", "get_body_argument",
            "getData", "getQuery", "getPostValue", "getQueryValue", "getBodyParam", "getQueryParam", "getRequiredBodyParam", "getRequiredParam", "getRequiredQueryParam", "fromPost", "fromQuery", "fromRoute", "fromHeader", "_getParam", "params", "getFormAttribute",
            "getVal", "getRawVal", "getArgument", "URLParam", "URLParamDefault", "QueryParameter", "PathParameter", "BodyParameter", "HeaderParameter", "PostValue", "GetQuery", "GetForm",          # MediaWiki · TYPO3 · iris · go-restful · GoFrame
            "get_param", "get_param_as_int", "get_param_as_float", "get_param_as_bool", "get_param_as_list"}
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


# 부르기 자체가 요청을 읽는 것 → 요청의 무엇인가 (Nuxt/h3 · express-validator)
_ASKS = {"readbody": "body", "readvalidatedbody": "body", "readrawbody": "body", "readformdata": "form", "readmultipartformdata": "form", "getquery": "query", "getvalidatedquery": "query", "getrouterparams": "params",
         "matcheddata": "body"}


# 요청과 이름을 주면 그 값을 돌려주는 도우미: intParam(req, "id") · ServletRequestUtils.getLongParameter(request, "id", 0) · query_int(request, "page").
# 이름의 낱말이 전부 여기 있고, 어디를 읽는지 말하는 낱말이 있거나 요청의 어느 묶음인지 적었을 때만이다
_READS = {"query": "query", "body": "body", "json": "body", "payload": "body", "form": "form", "post": "form", "path": "param", "route": "param", "param": "param", "params": "param", "parameter": "getParameter", "parameters": "getParameter"}
_READ_WORDS = frozenset((*_READS, "get", "read", "parse", "extract", "require", "required", "must", "optional", "opt", "safe", "clean", "raw", "single", "first", "to", "as", "from", "int", "integer", "long", "number", "num", "numeric", "positive",
                         "string", "str", "text", "bool", "boolean", "float", "double", "decimal", "uuid", "guid", "id", "date", "object", "value", "val", "variable", "var", "field", "url", "uri", "request", "req", "http", "by", "name", "or",
                         "default", "valid", "validated", "int32", "int64", "uint", "uint64"))
_REQS = frozenset(("req", "request", "ctx", "context", "c", "r", "httprequest", "httpservletrequest", "servletrequest", "exchange", "event", "gc"))
_BAGS = {"params": "params", "query": "query", "body": "body", "form": "form", "args": "query"}


def _cut(name: str) -> list:
    """getIntParam → get · int · param"""
    out = []
    for i, ch in enumerate(name):
        if ch == "_" or not out or ch.isupper() and (not name[i - 1].isupper() or name[i + 1:i + 2].islower()):
            out.append("")
        out[-1] += "" if ch == "_" else ch.lower()
    return [w for w in out if w]


def _helper(name: str, text: str, j: int) -> tuple | None:
    """→ _spoken 과 같다"""
    k, n = j + 1, len(text)
    if text[k:k + 1] == '"':                                 # helpers.GetIntParam("project_id", w, r): 이름을 먼저 적는 것 (Go)
        lit, e = _literal(text, k)
        ws, more = _cut(name), text[e:closing(text, j)].split(",")[1:]
        where = next((_READS[w] for w in ws if w in _READS), "")
        ok = where and lit.replace("_", "a").replace("-", "a").isalnum() and all(w in _READ_WORDS for w in ws) and any(x.strip() in ("r", "c", "ctx", "req", "request") for x in more)
        return ("request", [(lit, where)], closing(text, j) + 1) if ok else None
    while k < n and (text[k].isalnum() or text[k] in "_.?$->"):
        k += 1
    if text[k:k + 1] != ",":
        return None
    who, _dot, bag = text[j + 1:k].lstrip("$").replace("?.", ".").replace("->", ".").rpartition(".")
    if bag.lower() in _REQS and who in ("", "this", "self", "ctx", "context", "c"):
        who, bag = bag, ""
    elif who.rpartition(".")[2].lower() not in _REQS or bag not in _BAGS:
        return None
    lit, e = _literal(text, k + 1)
    if not lit or len(lit) > 40 or text[e:].lstrip()[:1] not in (")", ",") or not lit.replace("_", "a").replace("-", "a").replace(".", "a").isalnum():
        return None
    ws = _cut(name)
    where = next((_READS[w] for w in ws if w in _READS), "")
    if not all(w in _READ_WORDS for w in ws) or not bag and (not where or ws in (["query"], ["post"], ["json"])):
        return None
    return "request", [(bag, "."), (lit, "[")] if bag else [(lit, where)], closing(text, j) + 1


def _spoken(name: str, text: str, j: int) -> tuple | None:
    """request('id') (Laravel) · filter_input(INPUT_POST, 'id') · readBody(event) → (변수, [(속성, 읽은 방법)], 다음 자리)"""
    low = name.lower()
    if low in ("request", "input") or name == "I":           # Laravel 의 request('id') · ThinkPHP 의 input('post.id/d') 와 I('post.id')
        lit, e = _literal(text, j + 1)
        if not lit or text[e:].lstrip()[:1] not in (",", ")"):
            return None
        lit = lit if low == "request" else lit.split("/")[0].rpartition(".")[2]
        return "request()", [(lit, "input") if lit else ("all", "()")], closing(text, j) + 1
    if name in ("post", "required_param", "optional_param") and (lit := _literal(text, j + 1)[0]):                # October 의 post('id') · Moodle 의 required_param('id', PARAM_INT)
        return "request()", [(lit, "input" if name != "post" else "post")], closing(text, j) + 1
    if low in ("filter_input", "filter_input_array"):
        end = closing(text, j)
        box, _comma, rest = text[j + 1:end].partition(",")
        lit = _literal(rest, 0)[0] if low == "filter_input" else ""
        return ("_" + box.strip()[6:], [(lit, "[")] if lit else [], end + 1) if box.strip().startswith("INPUT_") else None
    if low in _ASKS:
        end = closing(text, j)
        if text[j + 1:end].split(",")[0].strip().split(".")[0] in ("event", "e", "req", "request", "ctx", "context"):
            return "request", [(_ASKS[low], ".")], end + 1
    if low.startswith(("read", "get", "parse", "collect", "receive", "load")) and any(w in low for w in ("body", "json", "payload")):              # node:http 서버가 스스로 만든 readJsonBody(req)
        end = closing(text, j)
        if text[j + 1:end].split(",")[0].strip() in ("req", "request", "ctx.req", "context.req"):
            return "request", [("body", ".")], end + 1
    return _helper(name, text, j)


_XE_SET = frozenset(("logged_info", "is_logged", "module_info", "grant", "site_module_info", "lang_type", "layout_info", "current_mid_url", "current_url", "request_uri", "oDocument", "member_info"))          # 서버가 채운다
# 클래스 이름으로 읽는 것: Tools::getValue('id_order') (PrestaShop) · Request::input('id') (Laravel) · JRequest::getVar('id') (Joomla)
_STATIC = {"Context": ("get", "getRequestVars"), "Flight": ("request",), "GeneralUtility": ("_GP", "_GET", "_POST", "_GPmerged"), "Tools": ("getValue", "getAllValues"), "Request": ("input", "get", "query", "post", "json", "all", "only"), "Input": ("get", "input", "all", "only", "post", "query", "json"),
           "JRequest": ("getVar", "getString", "getCmd", "getWord", "getInt")}


def _static(name: str, text: str, j: int) -> tuple | None:
    """→ _spoken 과 같다"""
    k = _word(text, j + 2)
    m = text[j + 2:k]
    if text[k:k + 1] != "(":
        return None
    end = closing(text, k)
    if name == "Context" and (lit := _literal(text, k + 1)[0]) and lit not in _XE_SET or name == "Context" and m == "getRequestVars":                            # 라이믹스/XE
        return "request()", [(lit, "input") if m == "get" else ("all", "()")], end + 1
    if name == "Flight" and m == "request" and end == k + 1:
        return "request", [], end + 1
    if name in ("Factory", "JFactory", "Mage", "Drupal") and m in ("getApplication", "app", "request") and end == k + 1:            # Factory::getApplication()->input->getInt('id') · \Drupal::request()->query->get('id')
        return "request" if m == "request" else "this", [], end + 1
    if m not in _STATIC.get(name, ()):
        return None
    lit, e = _literal(text, k + 1)
    return "request()", [(lit, "input") if lit and text[e:].lstrip()[:1] in (",", ")") else ("all", "()")], end + 1


# Go 의 라우터가 주소에서 꺼내 준 값: chi.URLParam(r, "id") · mux.Vars(r)["id"] · httprouter.ParamsFromContext(ctx).ByName("id")
_PACKAGE = {"chi": ("URLParam", "URLParamFromCtx"), "mux": ("Vars",), "pat": ("Param",), "way": ("Param",), "flow": ("Param",), "bunrouter": ("ParamsFromContext",), "httprouter": ("ParamsFromContext",)}


def _package(name: str, text: str, j: int) -> tuple | None:
    """→ _spoken 과 같다"""
    k = _word(text, j + 1)
    if text[j + 1:k] not in _PACKAGE[name] or text[k:k + 1] != "(":
        return None
    end = closing(text, k)
    head, comma, rest = text[k + 1:end].partition(",")
    lit = _literal(rest.lstrip(), 0)[0] if comma else ""
    return ("request", [(lit, "param") if lit else ("params", ".")], end + 1) if lit or not comma and head.strip() else None


_LEADS = frozenset(("return", "await", "if", "while", "typeof", "void", "in", "of", "case", "else", "throw", "yield", "not", "and", "or", "is", "when", "unless", "elif", "delete"))          # 이 말 뒤의 괄호는 부르기가 아니다


def shed(t: str) -> str:
    """getRequest<AuthedRequest>() → getRequest()"""
    for w in ("getRequest<", "getContext<"):
        while (i := t.find(w)) >= 0:
            d, j = 0, i + len(w) - 1
            while j < len(t):
                d += (t[j] == "<") - (t[j] == ">")
                j += 1
                if not d:
                    break
            t = t[:i + len(w) - 1] + t[j:]
    return t


def uncast(text: str) -> str:
    """타입만 바꿔 읽는 껍데기를 벗긴다: (req as any).user!.id → req.user!.id · (<any>req).user → req.user"""
    i = 0
    while " as " in text and (i := text.find(" as ", i)) >= 0:
        j = i
        while j and (text[j - 1].isalnum() or text[j - 1] in "_$.?!"):
            j -= 1
        k = len(text[:max(0, j - 1)].rstrip())
        w = k
        while w and (text[w - 1].isalnum() or text[w - 1] in "_$"):
            w -= 1
        if j < i and text[j - 1:j] == "(" and (w == k and text[k - 1:k] not in (")", "]", ">") or text[w:k] in _LEADS) and (end := closing(text, j - 1)) < len(text):
            text, i = text[:j - 1] + text[j:i] + text[end + 1:], j - 1          # ((req as any).user as User).id 의 바깥 것도 본다
        else:
            i += 4
    i = 0
    while "(<" in text and (i := text.find("(<", i)) >= 0:
        j = text.find(">", i)
        k = j + 1
        while j > 0 and k < len(text) and (text[k].isalnum() or text[k] in "_$.?!"):
            k += 1
        if j > 0 and k > j + 1 and text[k:k + 1] == ")" and text[i + 2:j].replace(".", "").replace("_", "").isalnum():
            text = text[:i] + text[j + 1:k] + text[k + 1:]
        else:
            i += 2
    return text


def chains(text: str, deep: int = 0) -> list:
    """→ [(변수, [(속성, 읽은 방법), …], 시작 자리)]. 읽은 방법: "." · "[" · 메서드 이름. 뒤에 다른 메서드가 붙어 값이 달라지면 마지막에 (이름, "()") 가 붙는다"""
    text = uncast(text) if not deep and (" as " in text or "(<" in text) else text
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
        elif text[j:j + 1] == "(" and (got := _spoken(name, text, j)) or text[j:j + 2] == "::" and (got := _static(name, text, j)) or text[j:j + 1] == "." and name in _PACKAGE and (got := _package(name, text, j)):
            name, mem, k = got[0], list(got[1]), got[2]
        while k < n:
            while text[k:k + 2] == "!!" or text[k:k + 2] in ("?.", "?[", "!.", "![") or text.startswith("?->", k):
                k += 2 if text[k:k + 2] == "!!" or text[k:k + 3] in ("?.[", "!.[") else 1          # req.params?.["id"]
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
            elif m[:3] == "get" and m[3:4].isupper() and not text[e + 1:end].strip() and m not in ("getContent", "getPayload"):
                mem.append((m[3].lower() + m[4:], "."))
            elif not text[e + 1:end].strip():
                if m not in _SAME:
                    mem.append((m, "()"))                    # 레코드의 docId() 이거나 값이 달라지는 부르기
            elif (not lit or text[e + 1:e + 2] == '"' and not mem) and (got := _helper(m, text, e)):          # ServletRequestUtils.getLongParameter(request, "id") · helpers.GetIntParam("id", w, r)
                name, mem, k = got[0], list(got[1]), got[2]
                continue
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
          "query_params": "query", "path_params": "path", "param": "path", "params": "path", "pathvalue": "path", "pathparam": "path", "pathvariable": "path", "routevalues": "path", "pathparameters": "path",
          "vars": "query/form", "post_vars": "form", "get_vars": "query", "urlparam": "query", "urlparamdefault": "query", "queryparameter": "query", "pathparameter": "path", "bodyparameter": "form", "headerparameter": "header", "postvalue": "form", "getform": "form", "getval": "query/form", "getrawval": "query/form", "getargument": "query/form", "getarguments": "query/form",
          "extractrequestparams": "query/form", "querystringparameters": "query", "multivaluequerystringparameters": "query", "multivalueheaders": "header", "httpheaders": "header", "requestheaders": "header", "getallheaders": "header",
          "apache_request_headers": "header", "getheaderline": "header", "get_header": "header", "get_request_header": "header", "getcookie": "cookie", "getparam": "query/form", "getpost": "form", "getget": "query",
          "getvar": "query/form", "getpostget": "query/form", "getgetpost": "query/form", "get_post": "query/form", "post_get": "query/form", "parsedbody": "body", "getcontent": "body", "getpayload": "body", "toarray": "body", "payload": "body", "text": "body", "receivetext": "body", "readformasync": "form", "parsebody": "body", "json_body": "body", "media": "body", "get_media": "body", "forms": "form", "bodyasclass": "body", "bodyasbytes": "body", "cookieparams": "cookie",
          "getdata": "body", "getquery": "query", "getpostvalue": "form", "getqueryvalue": "query", "frompost": "form", "fromquery": "query", "fromroute": "path", "fromheader": "header", "getbodyparam": "body",
          "getqueryparam": "query", "getrequiredbodyparam": "body", "getrequiredparam": "query/form", "getrequiredqueryparam": "query", "bodyparams": "body", "_getparam": "query/form", "get_param": "query/form", "get_param_as_int": "query", "get_param_as_float": "query", "get_param_as_bool": "query",
          "get_param_as_list": "query", "get_params": "query/form", "get_json_params": "body", "get_body_params": "body", "get_query_params": "query", "get_url_params": "path", "get_body": "body", "getjson": "body",
          "getrawinput": "body", "json_body": "body", "raw_body": "body", "uri_params": "path", "media": "body", "get_media": "body", "bodyasjson": "body", "bodyasstring": "body", "requestbody": "body",
          "getformattribute": "form", "getarray": "body", "bodytomono": "body", "bodytoflux": "body", "awaitbody": "body", "awaitbodyornull": "body",
          "get_cookie": "cookie", "get_argument": "query/form", "get_query_argument": "query", "get_body_argument": "form", "meta": "meta", "environ": "meta", "env": "meta", "_server": "meta", "server": "meta"}
_ROOTS = {"java": ("request", "req", "httpServletRequest", "httpRequest", "ctx", "routingContext", "rc", "headers", "httpHeaders", "requestHeaders"), "python": ("request", "event"),
          "php": ("_GET", "_POST", "_REQUEST", "_COOKIE", "_SERVER", "request", "req", "request()", "getallheaders()", "apache_request_headers()"),
          "go": ("c", "ctx", "context", "r", "req", "request", "gc", "ec"), "csharp": ("Request", "HttpContext", "context", "httpContext", "req", "request"), "ruby": ("params", "cookies", "request", "env"),
          "kotlin": ("request", "req", "call", "ctx", "context", "httpServletRequest", "httpRequest", "serverRequest", "headers", "httpHeaders", "requestHeaders"),
          "js": ("req", "request", "ctx", "c", "context", "cookies()", "headers()", "searchParams", "url", "event")}
_HINT = {k: (*{w.lower().rstrip("()") for w in v}, *{"python": ("self.kwargs", "self.get_", "form.", "req.", ".payload", "web.input"), "php": ("$this->input", "tools::", "->params", "getparam", "input", " i(", "(i(", "context::", "flight::", "post(", "->get(", "getval(", "required_param", "optional_param", "extractrequest"), "js": ("call.request",)}.get(k, ())) for k, v in _ROOTS.items()}
# 요청을 들고 있는 것: self.request, exchange.getRequest(), filterContext.HttpContext.Request, Yii::$app->request
_HELD = ("request", "req", "httprequest", "httpservletrequest", "serverrequest", "current_request", "_request")
_FALCON = ("media", "params", "get_media", "bounded_stream", "cookies")
_PHP_BOX = {"post": "form", "get": "query", "request": "query/form", "cookie": "cookie", "files": "form", "query": "query", "data": "body"}          # OpenCart 의 $this->request->post['x'] · CakePHP 2 의 ->data['x']
_PHP_GET = {"getint": "query/form", "getstring": "query/form", "getcmd": "query/form", "getword": "query/form", "getfloat": "query/form", "getuint": "query/form", "getraw": "query/form", "gethtml": "query/form"}
_N8N = {"bodyData": "body", "queryData": "query", "headerData": "header", "paramsData": "path", "requestObject": "request", "getBodyData": "body", "getQueryData": "query", "getHeaderData": "header", "getParamsData": "path",
        "getRequestObject": "request"}
_INSIDE = frozenset(("db", "database", "prisma", "storage", "scheduler", "orm", "repo", "repos", "services", "adapter"))
_EVENT = ("headers", "body", "querystringparameters", "pathparameters", "multivalueheaders", "multivaluequerystringparameters")


def family(lang: str) -> str:
    return "js" if lang in ("javascript", "typescript", "tsx") else lang


_RB_VALUE = frozenset(("id", "ids", "uuid", "guid", "uid", "token", "code", "number", "no", "key", "slug", "strip", "squish", "downcase", "upcase", "presence"))


def asked(root: str, mem: list, lang: str, header_get: bool = False) -> tuple:
    """요청에서 이름으로 읽은 값인가 → ([이름, 안쪽 이름 …], 어디에서). 요청을 통째로 가리키면 ([], 어디에서), 요청이 아니면 ([], "")"""
    held = False
    if lang == "python" and mem and (root == "req" and (mem[0][1].startswith("get_param") or mem[0][0] in _FALCON)):                  # Falcon. 이름이 req 인 것은 밖으로 보내는 요청일 때가 많아 그 틀의 메서드만 본다
        root = "request"
    if lang == "python" and root.lower().endswith("form") and len(mem) == 2 and mem[1] == ("data", ".") and mem[0][1] == ".":           # Flask-WTF 의 form.amount.data
        return [mem[0][0]], "form"
    if lang == "js" and root == "call" and mem and mem[0] == ("request", "."):                       # gRPC 처리 함수의 call.request.amount
        return [m for m, v in mem[1:] if v != "()"], "body"
    if lang == "js" and root == "this" and mem and mem[0][0] in _N8N:                                # n8n 의 웹훅 노드: this.getBodyData().amount
        return [m for m, v in mem[1:] if v != "()"], _N8N[mem[0][0]]
    if lang == "js" and mem and mem[0][0] in _INSIDE and mem[0][1] == ".":                            # ctx.db.query('orders') 는 요청의 query 가 아니다
        return [], ""
    if lang == "go" and len(mem) > 2 and mem[0] == ("Ctx", ".") and mem[1] == ("Input", "."):              # beego 의 this.Ctx.Input.Query("id")
        root, mem = "request", mem[2:]
    if lang == "php" and root == "this" and mem and (mem[0][1] in ("params", "_getParam") or mem[0] == ("params", "()") and len(mem) > 1):     # Laminas 의 $this->params()->fromPost('id') · $this->params('id')
        root, mem = "request", mem[mem[0] == ("params", "()"):]
    if lang == "php" and root in ("f3", "fw", "app", "request") and mem and mem[0][1] == "get" and mem[0][0].split(".")[0] in ("GET", "POST", "REQUEST", "PARAMS", "COOKIE") and "." in mem[0][0]:          # Fat-Free 의 $f3->get('POST.amount')
        box, _, rest = mem[0][0].partition(".")
        return [rest], {"GET": "query", "POST": "form", "PARAMS": "path", "COOKIE": "cookie"}.get(box, "query/form")
    if lang == "ruby" and root in ("req", "r") and mem and mem[0] == ("params", "."):               # Rack::Request · Roda
        root, mem = "params", mem[1:]
    if lang == "python" and root.split("_")[-1] in ("api", "ns") and mem and mem[0] == ("payload", "."):                       # Flask-RESTX
        return [m for m, v in mem[1:] if v != "()"], "body"
    if lang == "php" and root == "this" and mem and mem[0][0] == "extractRequestParams":             # MediaWiki
        return [m for m, v in mem[1:] if v != "()"], "query/form"
    if lang == "php" and root in ("r", "wgRequest") and mem and mem[0][1] in ("getVal", "getRawVal", "getText", "getInt", "getArray", "getBool"):
        return [mem[0][0]], "query/form"
    if lang == "python" and root == "web" and mem and mem[0] == ("input", "()"):                    # web.py
        return [m for m, v in mem[1:] if v != "()"], "query/form"
    if lang == "go" and mem and mem[0][1] == "ByName":       # func(w, r, ps httprouter.Params): ps.ByName("id")
        return [mem[0][0]], "path"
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
        if len(names) == 1 and mem[0][1] == "require":       # params.require(:order) 는 묶음, params.require(:order_id) 와 params.require(:amount).to_i 는 값이다
            to = mem[1][0] if len(mem) > 1 else ""
            return names if names[0].rsplit("_", 1)[-1] in _RB_VALUE or to in _RB_VALUE or to[:3] == "to_" and to not in ("to_h", "to_hash", "to_unsafe_h", "to_json", "to_unsafe_hash") else [], "query/form"
        return names, "query/form"
    where = _WHERE.get(root.lower().rstrip("()"), "")
    for i, (m, via) in enumerate(mem):
        if m.lower() == "payload" and lang == "js" and root != "request":              # hapi 는 request.payload. req.payload 는 로그인 토큰을 푼 것일 때가 많다
            return [], ""
        rest = [x for x, v in mem[i + 1:] if v != "()"]
        w = "" if via in (".", "[", "()") or where else {"get": "query/form", "post": "form"}.get(via) if lang == "php" else _WHERE.get(via.lower())
        w = w or not where and lang == "php" and (_WHERE.get(via.lower()) or _PHP_GET.get(via.lower()))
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
            if m == "post" and via == "()" and lang in ("python", "php"):                          # aiohttp 의 await request.post() · Yii 의 $app->request->post(). 자바스크립트의 request.post(url) 은 밖으로 보내는 요청이다
                where = "form"
                continue
            if lang == "php" and via == "." and m in _PHP_BOX and mem[i + 1:i + 2] and mem[i + 1][1] in ("[", ".", *_PHP_GET, "get", "getArray"):
                where = _PHP_BOX[m]
                continue
            where = {"GET": "query", "POST": "form"}.get(m) or _WHERE.get(m.lower()) or where
            if not where and lang == "php" and root in ("request", "req") and via == ".":          # $request->order_id
                return [m] + rest, "query/form"
            continue
        if via == "()" or where == "body" and lang in ("ruby", "python") and via == "." and m in ("read", "string", "rewind", "decode", "stream"):          # request.body.read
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


_LOOSE = {"js": ("JSON.parse", "Object.assign", "qs.parse", "querystring.parse"), "python": ("json.loads", "orjson.loads", "ujson.loads", "simplejson.loads", "dict"), "php": ("json_decode", "collect", "array_merge", "array_filter"),
          "ruby": ("JSON.parse",)}
_BUNDLES = frozenset(("body", "form", "query", "query/form", "post", "get", "request", "path"))


def boxed(text: str, lang: str) -> str:
    """요청 묶음을 통째로 담는 식이면 어느 묶음인지, 아니면 "": await req.json() · json.loads(request.data) · $request->all() · (await req.json()) as PayBody"""
    lang, s = family(lang), text.strip()[:400]
    while s[:1] == "(" or s.startswith(("await ", "...")):
        s = s[1:].lstrip() if s[0] == "(" else s[6:].lstrip() if s[0] == "a" else s[3:]
    for w in _LOOSE.get(lang, ()):
        if s.startswith(w + "("):
            return "body" if "php://input" in s or lang == "js" and ".text()" in s else boxed(s[len(w) + 1:].lstrip("{} ,").removeprefix("..."), lang)
    if s[:1] == "{" and s[1:].lstrip().startswith("..."):    # { ...req.body }
        s = s[1:].lstrip()[3:]
    got = chains(s)[:1]
    if not got or got[0][2] > 1 or any(x in s for x in ("&&", " and ", "==", " in ", " ? ")):
        return ""
    path, where = asked(got[0][0], got[0][1], lang)
    return where if not path and where in _BUNDLES else ""


_NOT_FIELD = frozenset(("length", "constructor", "prototype", "size", "keys", "values", "items", "entries"))


def fields(line: str, boxes: dict) -> list:
    """묶음을 담은 변수에서 이름으로 꺼내는 것: data["orderId"] · body.amount · form.get("to") → [(이름, 어느 묶음)]"""
    out = []
    for root, mem, _i in chains(line):
        if root in boxes and mem and mem[0][1] != "()" and mem[0][0] and (mem[0][1] != "." or mem[0][0] not in _NOT_FIELD):
            nm = mem[0][0]
            if nm.replace("_", "a").replace("-", "a").replace(".", "a").isalnum() and not nm.isdigit():
                out.append((nm, boxes[root]))
    return out


def pulled(text: str, boxes=()) -> list:
    """const { orderId, memo: m = "" } = req.body → [(orderId, body, 자리), (memo, body, 자리)]. 여러 줄에 걸쳐 적은 것도 읽는다. boxes: 묶음을 담아 둔 변수들"""
    out, i = [], text.find("}")
    while i >= 0:
        rest = text[i + 1:i + 160].lstrip()
        if rest[:1] == "=" and rest[1:2] not in ("=", ">"):
            rhs = rest[1:].split(";")[0].split("\n")[0].strip()
            rhs = rhs.replace("(await headers())", "headers()").replace("(await cookies())", "cookies()").removeprefix("await ").lstrip("( ")
            got = chains(rhs)[:1]
            path, where = asked(got[0][0], got[0][1], "js") if got and not got[0][2] else ([], "")
            if not where and got and not got[0][1] and not got[0][2] and got[0][0] in boxes:
                where = boxes[got[0][0]]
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


def asked_by_name(text: str, names) -> set:
    """주소의 이름을 글자로 대고 꺼낸 값이 들었는가 → 그 이름들: variables.get("policyId") · $request->route('form') · http.GetRouteValue("id")"""
    out = set()
    for n in names:
        for q in "'\"":
            i = text.find(q + n + q)
            while i > 0:
                if text[i - 1] in "([" and text[i + len(n) + 2:i + len(n) + 3] in (")", "]") and (text[i - 2].isalnum() or text[i - 2] in "_>)"):
                    out.add(n)
                i = text.find(q + n + q, i + 1)
    return out


def as_names(text: str, names) -> str:
    """이름을 대고 꺼낸 자리를 그 이름으로 바꾼 글: Form::findOrFail($request->route('form')) → Form::findOrFail(form)"""
    for n in sorted(asked_by_name(text, names)):
        for q in "'\"":
            i = text.find(q + n + q)
            while i > 0:
                a, z = i - 1, i + len(n) + 3
                if text[a] in "([" and text[z - 1:z] in (")", "]"):
                    while a and (text[a - 1].isalnum() or text[a - 1] in "_.$?!" or text[a - 1] == ">" and text[a - 2:a - 1] == "-" or text[a - 1] == "-" and text[a:a + 1] == ">"):
                        a -= 1
                    text = text[:a] + n + text[z:]
                    i = text.find(q + n + q, a)
                else:
                    i = text.find(q + n + q, i + 1)
    return text
