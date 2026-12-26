"""진입점 하나 → 그대로 붙여 넣어 보낼 수 있는 HTTP 요청 원문.

본문 전체를 채운다: DTO 필드(안쪽 객체까지), 프론트가 실제로 보내는 필드, 폼·JSON·파일 형식, 코드가 읽는 헤더와 쿠키, 로그인 방식(쿠키/토큰).
사람이 바꿀 곳은 정해진 표시뿐이다: {{HOST}} 대상 주소, {{SESSION}} 세션 쿠키 값, {{TOKEN}} 토큰, {{CSRF}} CSRF 토큰, {{SNAPSHOT}} 화면이 들고 있는 값(Livewire).
설명은 요청 안에 넣지 않고 notes 로 따로 준다 (요청에 섞이면 그대로 보낼 수 없다).
"""
from __future__ import annotations

import json
import re

from .bound import bound_of
from .livewire import FRAME as LIVE, PATH as LIVE_PATH, live_of
from .reqread import wire_header

NOT_HTTP = {"EVENT", "MQ", "IPC", "CRON", "CLI", "TASK", "WS", "MCP", "TOOL", "JOB", "RPC", "GRPC", "BOT"}
_NO_BODY = {"GET", "HEAD", "DELETE", "OPTIONS"}
_COOKIE = (("spring", "JSESSIONID"), ("servlet", "JSESSIONID"), ("jsp", "JSESSIONID"), ("struts", "JSESSIONID"), ("jax", "JSESSIONID"), ("django", "sessionid"),
           ("drf", "sessionid"), ("flask", "session"), ("laravel", "laravel_session"), ("php", "PHPSESSID"), ("codeigniter", "ci_session"), ("wordpress", "wordpress_logged_in"),
           ("rails", "_session_id"), ("asp", ".AspNetCore.Cookies"), ("express", "connect.sid"), ("nest", "connect.sid"), ("koa", "koa.sess"))
_OPT_KEYS = {"headers", "method", "params", "timeout", "credentials", "withCredentials", "mode", "cache", "signal", "responseType", "body", "data", "url", "baseURL"}
_TOKEN_HINT = ("jwt", "bearer", "oauth2resourceserver", "httpbearer", "access_token", "accesstoken", "x-auth-token", "authorization")


def value(name: str, typ: str = ""):
    """평범한 값. 공격 값이 아니라 검증을 통과할 만한 값을 넣는다"""
    n, t = (name or "").lower().replace("_", "").replace("-", ""), (typ or "").lower().rsplit(".", 1)[-1]
    if t in ("boolean", "bool") or n.startswith(("is", "has", "use")) and n.endswith(("yn", "flag", "enabled")):
        return True
    if n.endswith("yn"):
        return "Y"
    num = t in ("int", "integer", "long", "short", "number", "bigdecimal", "biginteger", "double", "float", "decimal")
    if "mail" in n:
        return "test@example.com"
    if any(w in n for w in ("phone", "mobile", "tel", "hp")) and not num:
        return "01012345678"
    if "password" in n or "passwd" in n or n in ("pw", "pwd"):
        return "Test1234!"
    if t in ("date", "localdate") or n.endswith("date") or n.endswith("dt") and not num:
        return "2026-01-01"
    if t in ("localdatetime", "instant", "datetime", "offsetdatetime", "zoneddatetime"):
        return "2026-01-01T00:00:00"
    if t == "uuid" or "uuid" in n:
        return "00000000-0000-4000-8000-000000000001"
    if any(w in n for w in ("amount", "price", "point", "balance", "fee", "total")):
        return 1000
    if n in ("page", "pageno", "pagenum"):
        return 1
    if n in ("size", "limit", "pagesize", "perpage"):
        return 10
    if num or n.endswith(("qty", "quantity", "count")) and not n.endswith("account") or n.endswith(("id", "seq", "idx", "no", "num")) and not n.endswith("uuid"):
        return 1
    if "url" in n or "uri" in n or "link" in n:
        return "https://example.com/"
    return "test"


def _inner(typ: str) -> tuple[str, str]:
    """'List<OrderItem>' → ('list', 'OrderItem'), 'OrderItem[]' → ('list', …), 'Optional<X>' → ('', X)"""
    t = (typ or "").strip().rstrip("?").strip()
    if t.endswith("[]"):
        return "list", t[:-2]
    if "<" in t and t.endswith(">"):
        head, arg = t.split("<", 1)
        head, arg = head.split(".")[-1], arg[:-1]
        if head in ("List", "Set", "Collection", "Iterable", "ArrayList", "Array", "IEnumerable", "MutableList"):
            return "list", arg
        if head in ("Map", "HashMap", "Record", "Dictionary"):
            return "map", ""
        return "", arg.split(",")[0]
    low = t.lower()
    if low.startswith(("list[", "set[", "sequence[")):
        return "list", t.split("[", 1)[1].rstrip("]")
    if low.startswith("optional["):
        return "", t.split("[", 1)[1].rstrip("]")
    return ("list", "") if t in ("List", "Set", "list", "array") else ("map", "") if t in ("Map", "dict", "Object", "object", "JsonNode", "ObjectNode") else ("", t)


def _real_names(src: str) -> dict:
    """`@RequestHeader("X-Channel") String channel` → {channel: X-Channel}. 요청에는 변수 이름이 아니라 적힌 이름을 쓴다"""
    out = {}
    for a in ("RequestParam", "RequestHeader", "PathVariable", "CookieValue", "RequestPart", "FromQuery", "FromHeader", "FromForm", "QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam",
              "QueryValue"):
        i = src.find(a + "(")
        while i >= 0:
            j = src.find(")", i)
            q = src[i + len(a) + 1:j]
            if '"' in q and j > 0:
                head = q.split('"')[0].replace(" ", "")
                rest = src[j + 1:j + 160].split(",")[0].split(")")[0].split()               # [final] String channel
                if len(rest) > 1 and rest[-1].replace("_", "a").isalnum() and head in ("", "value=", "name=", "Name="):
                    out[rest[-1]] = q.split('"')[1]
            i = src.find(a + "(", i + 1)
    return out


def _generic(la, info, f: str, ft: str) -> str:
    """필드 타입에서 `List` 만 남았으면 선언 줄에서 `List<Item>` 을 다시 읽는다"""
    if ft not in ("List", "Set", "Collection") or not info[2].get("file"):
        return ft
    for l in la.g._file_lines(info[2].get("repo") or "", info[2]["file"]):
        i = l.find(ft + "<")
        if i >= 0 and f in re.findall(r"\w+", l[i:]) and "(" not in l and ">" in l:
            return l[i:l.rindex(">") + 1]
    return ft


def of_type(la, repo: str, name: str, typ: str, depth: int = 0, how: str = "json"):
    kind, t = _inner(typ)
    if kind == "map":
        return {}
    if depth < 4 and t:
        info = la.dto_fields(repo, t)
        if info and not info[0]:                             # Pydantic: order_id: int
            shape = {f: ft for c in reversed(la.g._chain_of(info[2])) for f, ft in (c.get("shape") or {}).items()}
            info = (shape, info[1], info[2]) if shape else info
        if info and info[0]:
            wire = la.wire_names(info[2], how)
            v = {wire.get(f, f): of_type(la, repo, f, _generic(la, info, f, ft), depth + 1, how) for f, ft in list(info[0].items())[:60] if wire.get(f, f)}
            return [v] if kind else v
    v = value(name.rstrip("s") if kind else name, t)
    return [v] if kind else v


def headers_in(text: str) -> dict:
    """호출 코드의 headers: { 'X-A': 'b', Authorization: `Bearer ${t}` } → {이름: 고정값 또는 ''}"""
    i = (text or "").find("headers")
    i = text.find("{", i) if i >= 0 else -1
    if i < 0 or text[text.find("headers") + 7:i].strip(" :=\"'(") != "":
        return {}
    depth, j = 0, i
    while j < len(text):
        depth += (text[j] in "{[(") - (text[j] in "}])")
        j += 1
        if depth == 0:
            break
    out = {}
    for part in text[i + 1:j - 1].split(","):
        k, sep, v = part.partition(":")
        k, v = k.strip().strip("\"'[]"), v.strip()
        if sep and k and all(c.isalnum() or c in "-_" for c in k):
            out[k] = v[1:-1] if len(v) > 1 and v[0] in "\"'" and v[-1] == v[0] else ("Bearer " if "bearer" in v.lower() else "")
    return out


def _ui_calls(la, fid: str) -> list[str]:
    g, out = la.g, []
    for e in g.rev.get(fid, []):
        if e["type"] == "http" and e.get("call_idx") is not None:
            c = g.calls[e["call_idx"]]
            asg = (g.funcs.get(c["caller"]) or {}).get("assigns") or {}
            for a in c["args"][1:]:
                out.append(a.get("text", ""))
                out += [x.get("text", "") for i in a.get("idents", [])[:3] for x in asg.get(i, [])[:2]]
    return out


def _uses_token(la, fid: str, p: dict, hdr: dict) -> tuple[str, str]:
    """로그인 표시를 어디에 싣는가 → (머리글 이름, 앞말). 쿠키면 ('', '')"""
    ui = getattr(la.g, "_ui", None)
    for h, v in [*hdr.items(), *(ui.auth_headers.items() if ui else ())]:
        low = h.lower()
        if low == "authorization":
            return "Authorization", "Bearer "
        if "token" in low and "csrf" not in low and "xsrf" not in low or low == "x-api-key":
            return h, v if v.startswith("Bearer") else ""
    auth = p.get("auth") or {}
    txt = json.dumps([auth.get("decisive"), auth.get("evidence")], ensure_ascii=False, default=str).lower()
    return ("Authorization", "Bearer ") if any(w in txt for w in _TOKEN_HINT) else ("", "")


def _gql(v) -> str:
    if isinstance(v, dict):
        return "{" + ", ".join(f"{k}: {_gql(x)}" for k, x in v.items()) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(map(_gql, v)) + "]"
    return json.dumps(v, ensure_ascii=False)


def _enc(v) -> str:
    from urllib.parse import quote
    return quote("true" if v is True else "false" if v is False else str(v), safe="{}@:")


def _flat(d: dict, pre: str = "") -> list[tuple]:
    """폼으로 보낼 때: {a: {b: 1}} → a.b=1, {a: [1]} → a=1"""
    out = []
    for k, v in d.items():
        k = f"{pre}{k}"
        if isinstance(v, dict):
            out += _flat(v, k + ".")
        elif isinstance(v, list):
            out += _flat(v[0], k + "[0].") if v and isinstance(v[0], dict) else [(k, x) for x in v]
        else:
            out.append((k, v))
    return out


def build(la, fid: str, p: dict, mode: str = "plain", body: dict | None = None, override: dict | None = None) -> tuple[str, list[str]]:
    """→ (요청 원문, 덧붙일 설명). HTTP 진입점이 아니면 ('', 이유)"""
    from .dast import _norm_path
    e, fn, notes = p["entry"], la.g.funcs.get(fid) or {}, []
    method = (e.get("method") or "GET").upper()
    if method in NOT_HTTP or (e.get("framework") or "") in ("android", "ios", "cli", "message", "mcp", "llm-tool"):
        return "", ["HTTP 로 부르는 자리가 아니라 붙여 넣을 요청이 없습니다"]
    lang, fw, repo = fn.get("lang") or "", (e.get("framework") or "").lower(), e.get("repo") or fn.get("repo")
    path, _pv = _norm_path((p.get("ext_paths") or [e.get("path") or "/"])[0])
    if not path.startswith("/"):
        path = "/" + path
    ins = [i for i in p.get("inputs") or []]
    named = [i for i in ins if not i["whole"] and not i["name"].startswith("(") and not i.get("inside") and i["where"] != "request"]
    if "," in method or method in ("ANY", "REQUEST", "ALL", "USE", "*", ""):
        sends = bool(body or any(i["where"] in ("body", "form", "json", "post", "multipart", "files") or i["whole"] for i in ins))
        vs = [v.strip() for v in method.split(",")] if "," in method else ["GET", "POST"]
        method = next((v for v in vs if (v in ("POST", "PUT", "PATCH")) == sends), vs[0])
    other = []

    def val(i):
        v = (override or {}).get(i["name"])
        if v is None:
            v = value(i["name"], i.get("type", ""))
            if mode == "idor" and i.get("id_like"):
                other.append(i["name"])
                v = 2 if v == 1 else v
        return v
    query, form, js, files, head, cookies, gq, xml = {}, {}, {}, {}, {}, {}, {}, False
    hdr: dict = {}
    calls = _ui_calls(la, fid)
    for t in calls:
        hdr.update(headers_in(t))
    real = {**{n: v[3] for n, v in bound_of(la.g).fields(fn).items()}, **_real_names(la.names.fill(fn, la.g._fn_src(fn) or ""))} if lang in ("java", "kotlin", "csharp") else {}
    raw_js = lang in ("javascript", "typescript", "tsx")
    for i in named:
        w, n = (i["where"] or "").lower(), i["name"]
        n = real.get(n, n) if "{" + n + "}" not in path else n
        kind, _t = _inner(i.get("type", ""))
        v = [val(i)] if kind == "list" else val(i)
        if (i.get("type") or "").split(".")[-1] in ("MultipartFile", "UploadFile", "IFormFile") or w in ("files", "multipart", "file"):
            files[n] = v
        elif w in ("path", "path_params", "view_args", "match_info"):
            path = path.replace("{" + n + "}", _enc(v))
        elif w in ("header", "headers"):
            head[wire_header(n) if n.startswith("HTTP_") else n.replace("_", "-") if n.isupper() or lang == "python" else n] = v
        elif w in ("cookie", "cookies"):
            cookies[n] = v
        elif w == "graphql":
            gq[n] = v
        elif w in ("json", "get_json", "media"):
            js[n] = v
        elif w in ("body", "data"):
            (form if lang in ("php", "ruby") or method in _NO_BODY and not raw_js else js)[n] = v
        elif w in ("form", "forms", "post"):
            form[n] = v
        elif w in ("query/form", "request", "values") and method not in _NO_BODY:
            form[n] = v
        else:
            query[n] = v
    for i in ins if fw != LIVE else ():
        if not i["whole"]:
            continue
        w, v = (i["where"] or "").lower(), None
        if i.get("type"):
            v = of_type(la, repo, i["name"], i["type"], how="json" if w == "body" else "form")
        if w == "graphql":
            gq[i["name"]] = v if v is not None else {}
            continue
        if not isinstance(v, (dict, list)):
            sent = sorted({k for f in la.frontend_fields(fid) for k in f["fields"]} - _OPT_KEYS)
            v = {k: value(k) for k in sent}
            if not v and not js and not form and not body:
                notes.append("본문에 어떤 값이 들어가는지 코드에서 찾지 못했습니다. 실제 화면에서 보낸 요청과 비교해 채우세요")
        if i.get("under"):                                   # Struts·Razor 는 product.name=… 처럼 필드 이름을 앞에 적는다
            v = {i["under"]: v}
        if isinstance(v, list):
            js = v if not js else js
        elif w == "query" and i.get("type"):
            query.update({k: x for k, x in v.items() if k not in query})
        elif "form" in w or (lang in ("php", "ruby") and w == "body"):
            (query if method in _NO_BODY else form).update({k: x for k, x in v.items() if k not in form})
        elif isinstance(js, dict):
            js.update({k: x for k, x in v.items() if k not in js})
    for i in ins:                                            # 요청 객체 안의 번호: 객체의 필드에 이미 있으면 값만 바꾸고, 없으면 적는다
        if i.get("inside"):                                  # 화면이 보내는 필드를 알면 그것이 정확하다
            w, v = (i["where"] or "").lower(), val(i)
            tgt = js if w in ("body", "json", "get_json", "data", "media") and lang not in ("php", "ruby") and isinstance(js, dict) and not form else query if w == "query" or method in _NO_BODY and w != "body" else form
            *up, last = i["inside"].split(".")
            last = next((n for t in ins if t["whole"] and t.get("type") and (d := la.dto_fields(repo, t["type"])) for f, n in la.wire_names(d[2], "json" if w == "body" else "form").items() if f == last and n), last)
            for k in up:
                tgt = tgt.setdefault(k, {}) if isinstance(tgt.get(k, {}), dict) else tgt
            if not any(_norm(k) == _norm(last) for k in tgt):
                tgt[last] = v
            elif mode == "idor":
                tgt[next(k for k in tgt if _norm(k) == _norm(last))] = v
    if body:
        add = {k: (value(k) if v == "..." else v) for k, v in body.items()}
        if method in _NO_BODY and method != "DELETE":
            method = "POST"
        tgt = form if form and not js else js
        if isinstance(tgt, list):
            tgt = tgt[0] if tgt and isinstance(tgt[0], dict) else {}
        under = next((i["under"] for i in ins if i.get("under")), "")
        (tgt.setdefault(under, {}) if under else tgt).update(add)
    for a in (fn.get("annotations") or []):
        c = str((a.get("kv") or {}).get("consumes", "")).lower()
        if "xml" in c:
            xml = True
        elif "urlencoded" in c and isinstance(js, dict):
            form, js = {**js, **form}, {}
        elif "multipart" in c and not files:
            files["file"] = "x"
    for v in re.findall(r"\{(\w+)\}", path):          # 코드에서 타입을 못 본 경로 값
        path = path.replace("{" + v + "}", _enc(value(v)))
    gm, page = path.partition("#"), ""
    if fw == LIVE:                                           # 모든 컴포넌트가 한 주소를 쓴다. 무엇을 부를지는 본문에 적는다
        by = {i["name"]: i for i in ins}
        part = live_of(la.g).sent(e, fn, [i["name"] for i in ins if i["where"] == LIVE], lambda n, t: val({**by.get(n, {}), "name": n, "type": t}))
        part["updates"].update({k: value(k) if v == "..." else v for k, v in (body or {}).items()})
        page = _norm_path(((p.get("auth") or {}).get("page") or ["", ""])[1])[0] if (p.get("auth") or {}).get("page") else ""
        for v in re.findall(r"\{(\w+)\}", page):
            page = page.replace("{" + v + "}", _enc(value(v) if any(w in v.lower() for w in ("slug", "name", "type", "code", "token", "key", "lang", "locale")) else 1))          # {order}: 모델의 번호
        method, path, fw = "POST", LIVE_PATH.rstrip("#"), "laravel"
        query, form, files, js = {}, {}, {}, {"_token": "{{CSRF}}", "components": [part]}
        hdr["X-Livewire"] = "true"
        notes.append(f"화면({page or '이 컴포넌트가 놓인 화면'})을 열고 아무 버튼이나 눌러 잡힌 /livewire/update 요청에서 updates 와 calls 만 위처럼 바꾸면 됩니다. "
                     "{{SNAPSHOT}} 은 서버가 서명한 값이라 지어낼 수 없고, {{CSRF}} 는 화면 HTML 의 data-csrf 값입니다")
        notes.append("Livewire 4 는 주소가 /livewire-<글자 8개>/update 입니다. 화면 HTML 의 data-update-uri 에 적혀 있습니다")
    elif gm[1]:
        op, _, field = gm[2].partition(".")
        args = "(" + ", ".join(f"{k}: {_gql(v)}" for k, v in gq.items()) + ")" if gq else ""
        method, path = "POST", gm[0] or "/graphql"
        js, form = {"query": f"{'mutation' if op == 'Mutation' else 'query'} {{ {field}{args} {{ __typename }} }}"}, {}
        notes.append("돌려받는 값이 숫자·글자 하나면 끝의 { __typename } 을 지우세요")
    # ---- 원문
    url = path + ("?" + "&".join(f"{_enc(k)}={_enc(v)}" for k, v in _flat(query)) if query else "")
    hs = [("Host", "{{HOST}}"), ("User-Agent", "Mozilla/5.0"), ("Accept", "application/json, text/html, */*")]
    ui = getattr(la.g, "_ui", None)
    data = ""
    if files and method not in _NO_BODY:
        bd = "----FormBoundary7MA4YWxk"
        fields = _flat({**(js if isinstance(js, dict) else {}), **form})
        data = "".join(f'--{bd}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{_txt(v)}\r\n' for k, v in fields)
        data += "".join(f'--{bd}\r\nContent-Disposition: form-data; name="{k}"; filename="test.txt"\r\nContent-Type: text/plain\r\n\r\ntest\r\n' for k in files) + f"--{bd}--\r\n"
        hs.append(("Content-Type", f"multipart/form-data; boundary={bd}"))
    elif xml:
        data = '<?xml version="1.0" encoding="UTF-8"?>\n<request>' + "".join(f"<{k}>{_txt(v)}</{k}>" for k, v in _flat({**(js if isinstance(js, dict) else {}), **form})) + "</request>"
        hs.append(("Content-Type", "application/xml"))
        notes.append("XML 의 바깥 태그 이름은 코드에서 알 수 없어 <request> 로 적었습니다")
    elif js:
        if isinstance(js, dict):
            js.update({k: v for k, v in form.items() if k not in js})
        data = json.dumps(js, ensure_ascii=False, indent=2)
        hs.append(("Content-Type", "application/json"))
    elif form and method not in _NO_BODY:
        data = "&".join(f"{_enc(k)}={_enc(v)}" for k, v in _flat(form))
        hs.append(("Content-Type", "application/x-www-form-urlencoded"))
    status = (p.get("auth") or {}).get("status", "UNKNOWN")
    th, pre = _uses_token(la, fid, p, hdr)
    if status != "PUBLIC":
        if th:
            hs.append((th, pre + "{{TOKEN}}"))
        else:
            cookies = {next((c for k, c in _COOKIE if k in fw), "SESSIONID"): "{{SESSION}}", **cookies}
    if status == "UNKNOWN":
        notes.append("로그인이 필요한지 코드에서 확인하지 못했습니다. 세션을 뺀 요청도 보내 보세요")
    if method not in ("GET", "HEAD", "OPTIONS"):
        csrf = "X-CSRFToken" if "django" in fw else (ui.csrf_header(repo) if ui else "")
        if csrf and not th and "{{CSRF}}" not in data:
            hs.append((csrf, "{{CSRF}}"))
            if "django" in fw:
                cookies["csrftoken"] = "{{CSRF}}"
            notes.append("CSRF 토큰이 필요합니다. 같은 세션으로 연 화면에서 값을 가져와 {{CSRF}} 에 넣으세요")
        hs += [("Origin", "https://{{HOST}}"), ("Referer", "https://{{HOST}}" + (page or "/"))]
    have = {k.lower() for k, _ in hs} | {"content-length", "cookie", "host", "connection"}
    for k, v in [*head.items(), *((k, v) for k, v in hdr.items() if v and v != "Bearer ")]:
        if k.lower() not in have:
            have.add(k.lower())
            hs.append((k, next((x for h, x in hdr.items() if h.lower() == k.lower() and x and x != "Bearer "), v)))
    if cookies:
        hs.append(("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items())))
    if data:
        hs.append(("Content-Length", str(len(data.encode("utf-8")))))
    if other:
        notes.append(f"{', '.join(dict.fromkeys(other))} 를 다른 사용자의 값으로 바꿔 보내세요. 남의 데이터가 나오면 취약합니다")
    clean = [(k, str(v).replace("\r", "").replace("\n", "")) for k, v in hs]
    return f"{method} {url} HTTP/1.1\n" + "\n".join(f"{k}: {v}" for k, v in clean) + "\n\n" + data, notes


def _norm(s: str) -> str:
    return s.replace("_", "").replace("-", "").lower()


def _txt(v) -> str:
    return "true" if v is True else "false" if v is False else str(v)
