"""Azure Functions 를 코드에 직접 적는 네 가지 방식 → 진입점과, 그 함수가 누구에게나 열려 있는지.

  JS · TS v4  app.http('이름', { methods, route, authLevel, handler })              authLevel 을 안 적으면 anonymous
  Python v2   @app.route(route=…, methods=…, auth_level=…) · FunctionApp(http_auth_level=…)   안 적으면 FUNCTION
  Java        @FunctionName("이름") + @HttpTrigger(methods = …, route = …, authLevel = …)      안 적으면 FUNCTION
  C#          [Function("이름")] + [HttpTrigger(AuthorizationLevel.…, "get", Route = …)]       안 적으면 Function

기본값이 방식마다 다르다. function.json 에 적는 옛 방식은 serverless.py 가 읽는다.
주소 앞에는 host.json 의 extensions.http.routePrefix 가 붙는다 (기본 api)."""
from __future__ import annotations

from .imported import JS
from .pathrules import blank, close, split

_JS_CALLS = {"http": "", "get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "deleteRequest": "DELETE"}
_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def _bare(s: str) -> str:
    """따옴표를 벗긴 글. 문자열이 아니면 "" """
    s = s.strip()
    return s[1:-1] if len(s) > 1 and s[0] == s[-1] and s[0] in "\"'`" else ""


def _verbs(text: str) -> str:
    words = "".join(c if c.isalpha() else " " for c in text.upper()).split()
    return ",".join(v for v in _VERBS if v in words)


def _args(text: str, line: int, word: str) -> tuple[list, int]:
    """line 번째 줄부터 처음 나오는 word( 의 인자들과 끝나는 줄"""
    at = sum(len(x) + 1 for x in text.split("\n")[:line - 1])
    i = text.find(word, at)
    o = text.find("(", i) if i >= 0 else -1
    if o < 0:
        return [], line
    e = close(text, o)
    return [x.strip() for x in split(text[o + 1:e])], text.count("\n", 0, e) + 1


def _props(obj: str) -> dict:
    """{ a: 1, handler(req) { … }, b } → {이름: 값}"""
    out = {}
    for x in split(obj.strip()[1:-1]) if obj.strip().startswith("{") else ():
        x = x.strip()
        k, sep, v = x.partition(":")
        name = _bare(k) or k.strip()
        if sep and name.isidentifier():
            out[name] = v.strip()
        else:                                                # handler(req, ctx) { … } · async handler(…) · handler
            head = x.partition("(")[0].split()
            if head:
                out[head[-1]] = "(" if "(" in x else head[-1]
    return out


def prefix(g, repo: str, file: str) -> str:
    """이 함수 앱의 host.json 이 정한 주소 앞부분"""
    near = [(d, p) for d, p in (g.xconf.get(repo) or {}).get("azure_prefix") or [] if not d or file.startswith(d + "/")]
    return max(near)[1] if near else "api"


def _note(level: str, why: str = "") -> str:
    return "미들웨어: " + (f"public(Anonymous{why})" if level.lower() == "anonymous" else f"functionkey-auth({level or 'Function'})")


def _js(F, repo: str, file: str, top: dict) -> None:
    g, text = F.g, None
    for c in F.calls_by_file[(repo, file)]:
        recv = c["recv"].strip()
        if c["name"] not in _JS_CALLS or len(c["args"]) < 2 or recv.rsplit(".", 1)[-1] != "app" or \
                ((top.get("imports") or {}).get(recv.split(".")[0]) or {}).get("mod") != "@azure/functions":
            continue
        text = text if text is not None else blank(F.text(repo, file))
        args, end = _args(text, c["line"], "." + c["name"])
        name = _bare(args[0]) if args else ""
        if len(args) < 2:
            continue
        p = _props(args[1]) or {"handler": args[1]}
        h, outer = p.get("handler", ""), []
        while h and not h.startswith(("(", "async", "function")) and "=>" not in h.partition("(")[0] and h.endswith(")"):          # handler: withAuth(run)
            fn, _, rest = h.partition("(")
            outer.append(fn.strip())
            h = (split(rest[:-1]) or [""])[0].strip()
        if h.isidentifier():
            fids = g.file_funcs.get((repo, file, h)) or g.resolver.imported.func(top, (top.get("imports") or {}).get(h) or {"mod": "", "name": h})
        else:                                                # 그 자리에 적은 함수
            fids = [f["id"] for f in F.by_file[(repo, file)] if c["line"] <= f["line"] <= end and (f["name"] == "handler" or f["kind"] == "anon")]
        if not fids:
            continue
        level = _bare(p.get("authLevel", ""))
        note = _note(level or "anonymous", "" if level else ": authLevel 을 적지 않으면 anonymous") if not p.get("authLevel") or level else ""
        if outer:                                            # 누구나 부르게 열어 두고 감싼 함수가 확인하는 방식: 감싼 쪽을 먼저 본다
            note = (note.replace("public(Anonymous", "Anonymous(authLevel") if note else "미들웨어: ") + ", " * bool(note) + ", ".join(outer)
        F.add(fids[0], _JS_CALLS[c["name"]] or _verbs(p.get("methods", "")) or "GET,POST", f"/{prefix(g, repo, file)}/" + (_bare(p.get("route", "")) or name),
              "azure-functions", file, c["line"], c["code"], note)


def _python(F, repo: str, file: str, whole: str) -> None:
    for f in F.by_file[(repo, file)]:
        for a in f.get("annotations") or []:
            if a["name"] != "route" or not a.get("recv"):
                continue
            kv = a.get("kv") or {}
            level = str(kv.get("auth_level") or whole).rsplit(".", 1)[-1].strip("'\"")
            F.add(f["id"], _verbs(str(kv.get("methods", ""))) or "GET,POST", f"/{prefix(F.g, repo, file)}/" + str(kv.get("route") or (a["args"] or [f["name"]])[0]).strip("/"),
                  "azure-functions", file, a["line"], f"@{a['recv']}.route(route={kv.get('route', '')})", _note(level.capitalize()))


def _annotated(F, repo: str, file: str) -> None:
    """Java @HttpTrigger(…) · C# [HttpTrigger(…)]"""
    for f in F.by_file[(repo, file)]:
        mark = next((a for a in f.get("annotations") or [] if a["name"] in ("Function", "FunctionName")), None)
        if mark is None or not any("HttpTrigger" in p for ps in f.get("param_annos") or [] for p in ps):
            continue
        args, _ = _args(blank(F.g._fn_src(f)), 1, "HttpTrigger")
        kv = {k.strip().lower(): v.strip() for k, s, v in (x.partition("=") for x in args) if s and k.strip().isidentifier()}
        level = next((x.rsplit("AuthorizationLevel.", 1)[1].split()[0].strip("),]") for x in args if "AuthorizationLevel." in x), "Function")
        name = str((mark.get("args") or [f["name"]])[0]).strip("\"'")
        F.add(f["id"], _verbs(kv.get("methods", "") or " ".join(x for x in args if _bare(x))) or "ANY", f"/{prefix(F.g, repo, file)}/" + (_bare(kv.get("route", "")) or name).strip("/"),
              "azure-functions", file, f["line"], f"{mark['name']}({name}) {args[0] if args else ''}"[:160], _note(level.capitalize()))


def entries(F) -> None:
    """F = frameworks._Fw"""
    g = F.g
    levels = {}                                              # 저장소 → FunctionApp(http_auth_level=…)
    for c in g.calls:
        fn = g.funcs.get(c["caller"])
        if c["name"] == "FunctionApp" and fn and fn["lang"] == "python":
            got = next((a["text"] for a in c["args"] if "AuthLevel." in a["text"]), "")
            levels[fn["repo"]] = got.rsplit(".", 1)[-1] or "Function"
    for (repo, file) in list(F.by_file):
        top = g.funcs.get(g.file_scope.get((repo, file)) or "") or {}
        lang = top.get("lang")
        if lang in JS:
            if any(i.get("mod") == "@azure/functions" for i in (top.get("imports") or {}).values()):
                _js(F, repo, file, top)
        elif lang == "python":
            if uses(top):
                _python(F, repo, file, levels.get(repo, "Function"))
        elif lang in ("java", "kotlin", "csharp"):
            _annotated(F, repo, file)


def uses(top: dict) -> bool:
    """azure.functions 를 가져다 쓰는 파이썬 파일인가 (@app.route 가 Flask 의 것이 아니다)"""
    return any(str(i.get("mod")).split(".")[:2] == ["azure", "functions"] for i in (top.get("imports") or {}).values())
