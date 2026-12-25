"""서버리스 배포 설정 → 함수마다 어떤 주소로 열려 있고 그 길에 인증이 있는가.

지원: AWS SAM(template.yaml 의 AWS::Serverless::Function), Serverless Framework(serverless.yml), Azure Functions(function.json).
함수 하나에 길이 여럿일 수 있다: API Gateway 에는 인증을 걸어 두고 함수 주소(Function URL)는 열어 두면 그쪽으로 그냥 들어온다.
"""
from __future__ import annotations

import json
import posixpath

from ..common import load_yaml_docs

_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_JS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx")


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _line(text: str, start: int, *words) -> int:
    """start 번째 줄부터 words 를 차례로 찾은 줄 번호 (못 찾으면 마지막으로 찾은 줄)"""
    ls, at = text.split("\n"), max(start, 1)
    for w in words:
        at = next((n for n in range(at, len(ls) + 1) if ls[n - 1].strip().lstrip("- ").strip("'\"").startswith(w)), at)
    return at


def _path(p) -> str:
    """{proxy+} 는 그 아래 전부"""
    p = "/" + str(p or "").strip().strip("/")
    return p.replace("{proxy+}", "**").replace("$default", "**")


def _way(kind, method, path, line, auth=(), anon="", ip=False) -> dict:
    m = str(method or "ANY").upper()
    return {"kind": kind, "method": m if m in _VERBS else "ANY", "path": path, "line": line, "auth": [str(a) for a in auth if a], "anon": anon, "ip": ip}


# ------------------------------------------------------------------ AWS SAM
def _sam_auth(own: dict, api: dict, body: bool) -> tuple[list, str]:
    """이벤트에 적은 Auth 와 API 전체의 Auth → (인증 이름들, 이 주소만 인증을 끈 까닭)"""
    name, default = own.get("Authorizer"), api.get("DefaultAuthorizer")
    if body and own.get("OverrideApiAuth") is not True:      # DefinitionBody 가 있는 API 는 이벤트의 Auth 를 그냥은 덮어쓰지 못한다
        name = None if default else name
    if name is not None and str(name).upper() == "NONE":     # 안 적은 것(None)과 NONE 이라고 적은 것은 다르다
        return [], f"Auth.Authorizer: NONE 으로 이 주소만 인증({default})을 껐다" if default else ""
    out = [name or default]
    if own.get("ApiKeyRequired", api.get("ApiKeyRequired")) is True:
        out.append("API 키")
    return [x for x in out if x], ""


def _sam(doc: dict, text: str, rel: str) -> list[dict]:
    res, glob = _d(doc.get("Resources")), _d(doc.get("Globals"))
    apis = {n: _d(_d(r).get("Properties")) for n, r in res.items() if _d(r).get("Type") in ("AWS::Serverless::Api", "AWS::Serverless::HttpApi")}
    urls = {}
    public = {str(_d(_d(r).get("Properties")).get("FunctionName")).split(".")[0] for r in res.values()
              if _d(r).get("Type") == "AWS::Lambda::Permission" and _d(_d(r).get("Properties")).get("Principal") == "*"}
    for r in res.values():
        if _d(r).get("Type") == "AWS::Lambda::Url":
            p = _d(_d(r).get("Properties"))
            urls[str(p.get("TargetFunctionArn")).split(".")[0]] = p
    out = []
    for name, r in res.items():
        if _d(r).get("Type") not in ("AWS::Serverless::Function", "AWS::Lambda::Function"):
            continue
        p, gf = _d(_d(r).get("Properties")), _d(glob.get("Function"))
        at = _line(text, 1, name + ":")
        ways, other = [], []
        for en, ev in _d(p.get("Events")).items():
            ty, ep = _d(ev).get("Type"), _d(_d(ev).get("Properties"))
            if ty not in ("Api", "HttpApi"):
                other.append(str(ty))
                continue
            api = apis.get(str(ep.get("RestApiId") or ep.get("ApiId"))) or _d(glob.get(ty))
            whole = _d(api.get("Auth"))
            auth, anon = _sam_auth(_d(ep.get("Auth")), whole, "DefinitionBody" in api)
            ways.append(_way("aws-api-gateway", ep.get("Method"), _path(ep.get("Path") or "$default"), _line(text, at, en + ":"), auth, anon,
                             bool(_d(whole.get("ResourcePolicy")).get("IpRangeWhitelist"))))
        url = p.get("FunctionUrlConfig") or gf.get("FunctionUrlConfig") or urls.get(name)
        if isinstance(url, dict):
            open_ = str(url.get("AuthType")).upper() != "AWS_IAM"
            mine = url is not urls.get(name) or name in public          # 따로 적은 AWS::Lambda::Url 은 누구나 부를 권한(AWS::Lambda::Permission)까지 적어야 열린다
            ways.append(_way("aws-function-url", "ANY", "/", _line(text, at, "FunctionUrlConfig"), ["AWS_IAM"] if not open_ else [] if mine else ["호출 권한이 없어 거절된다"],
                             "AuthType: NONE — 함수 주소(Function URL)를 아는 누구나 바로 부른다. API Gateway 에 건 인증은 이 길을 지키지 않는다" if open_ and mine else ""))
        handler = p.get("Handler") or gf.get("Handler")
        code = p.get("CodeUri") or gf.get("CodeUri")
        if handler and (ways or other):
            out.append({"file": rel, "line": at, "name": str(name), "handler": str(handler), "code": code if isinstance(code, str) else "", "ways": ways, "events": other})
    return out


# ------------------------------------------------------------------ Serverless Framework
def _sls(doc: dict, text: str, rel: str) -> list[dict]:
    out = []
    fns = doc.get("functions")
    merged = {}
    for x in fns if isinstance(fns, list) else [fns]:
        merged.update(_d(x))
    prov = _d(doc.get("provider"))
    ip = "aws:SourceIp" in json.dumps(prov.get("resourcePolicy") or _d(prov.get("apiGateway")).get("resourcePolicy") or "", default=str)
    for name, f in merged.items():
        f = _d(f)
        at = _line(text, 1, "functions:", str(name) + ":")
        ways, other = [], []
        for ev in f.get("events") or []:
            ev = {ev: None} if isinstance(ev, str) else _d(ev)
            for ty, v in ev.items():
                if ty not in ("http", "httpApi"):
                    other.append(str(ty))
                    continue
                if isinstance(v, str):
                    m, _, path = v.strip().rpartition(" ")
                    v = {"method": m, "path": "" if path == "*" else path}
                v = _d(v)
                a = v.get("authorizer")
                a = a.get("name") or a.get("arn") or a.get("id") or a.get("type") if isinstance(a, dict) else a
                ways.append(_way("aws-api-gateway", v.get("method"), _path(v.get("path") or "$default"), _line(text, at, str(ty) + ":"),
                                 [a, "API 키" if v.get("private") is True else ""], "", ip))
        url = f.get("url")
        if url:
            iam = "aws_iam" in str(_d(url).get("authorizer")).lower()
            ways.append(_way("aws-function-url", "ANY", "/", _line(text, at, "url:"), ["AWS_IAM"] if iam else [],
                             "" if iam else "url 에 authorizer 가 없다 — 함수 주소(Function URL)를 아는 누구나 바로 부른다. API Gateway 에 건 인증은 이 길을 지키지 않는다"))
        if f.get("handler") and (ways or other):
            out.append({"file": rel, "line": at, "name": str(name), "handler": str(f["handler"]), "code": "", "ways": ways, "events": other})
    return out


# ------------------------------------------------------------------ Azure Functions
def _azure(text: str, rel: str) -> list[dict]:
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    ways, other = [], []
    here = posixpath.dirname(rel)
    for b in _d(doc).get("bindings") or []:
        ty = str(_d(b).get("type"))
        if ty.lower() != "httptrigger":
            other += [ty] if ty.lower().endswith("trigger") else []
            continue
        lvl = str(b.get("authLevel") or "function").lower()
        for m in b.get("methods") or ["ANY"]:
            ways.append(_way("azure-http", m, _path("api/" + str(b.get("route") or here.rsplit("/", 1)[-1]).replace("?}", "}")), _line(text, 1, "authLevel"),
                             [] if lvl == "anonymous" else [f"함수 키({lvl})"]))
    if not (ways or other):
        return []
    script = str(doc.get("scriptFile") or "")
    return [{"file": rel, "line": 1, "name": here.rsplit("/", 1)[-1], "handler": script.rsplit(".", 1)[0] + "." + str(doc.get("entryPoint") or "") if script else
             "." + str(doc.get("entryPoint") or ""), "code": "", "ways": ways, "events": other, "azure": True}]


def wants(name: str, text: str) -> bool:
    """이 파일이 서버리스 배포 설정인가"""
    if name == "function.json":
        return '"bindings"' in text
    if not name.endswith((".yml", ".yaml")):
        return False
    return "AWS::Serverless::Function" in text or "AWS::Lambda::Url" in text or name.startswith("serverless.") and "functions:" in text


def parse(text: str, rel: str) -> list[dict]:
    if rel.endswith(".json"):
        return _azure(text, rel)
    out = []
    for doc in load_yaml_docs(text):
        if isinstance(doc, dict):
            out += _sam(doc, text, rel) if "Resources" in doc else _sls(doc, text, rel) if "functions" in doc else []
    return out


# ------------------------------------------------------------------ 설정에 적힌 handler → 코드의 함수
# 웹 프레임워크 앱을 통째로 함수 하나로 올리는 어댑터 (Express · FastAPI · Spring …)
_ADAPTERS = ("serverless-http", "serverless-express", "aws-lambda-fastify", "@fastify/aws-lambda", "hono/aws-lambda", "mangum", "awsgi", "apig_wsgi",
             "springbootlambdacontainerhandler", "springbootproxyhandlerbuilder", "springlambdacontainerhandler")


def whole_app(g, repo: str, x: dict, fid: str) -> bool:
    """이 함수가 앱 하나를 통째로 받아 넘기는 어댑터인가"""
    if x["handler"] == "wsgi_handler.handler":               # serverless-wsgi 플러그인
        return True
    file = g.funcs[fid]["file"] if fid else next((f for f in _files(g, repo, x)), "")
    text = "\n".join(g._file_lines(repo, file) or []).lower() if file else ""
    return any(w in text for w in _ADAPTERS)


def _base(x: dict) -> str:
    base = posixpath.normpath(posixpath.join(posixpath.dirname(x["file"]), x["code"] or "."))
    return "" if base == "." else base + "/"


def _files(g, repo: str, x: dict) -> list:
    """handler 의 앞부분(모듈)이 가리키는 소스 파일들"""
    base, mod = _base(x), x["handler"].rpartition(".")[0]
    if x.get("azure") and not mod:
        mod = "__init__" if (repo, base + "__init__.py") in g.file_scope else "index"
    full = posixpath.normpath(base + mod)
    here = [f for f in (full + e for e in _JS + (".py", ".rb")) if (repo, f) in g.file_scope]
    if here:
        return here
    tail = "/" + mod.rsplit("/", 1)[-1]                      # 빌드 결과(dist/…)를 가리킨다: 이름이 같은 소스가 하나뿐이면 그것
    here = [f for r, f in g.file_scope if r == repo and f.startswith(base.split("/")[0]) and f.endswith(_JS + (".py",)) and ("/" + f.rsplit(".", 1)[0]).endswith(tail)]
    return here if len(here) == 1 else []


def find(g, repo: str, x: dict) -> str:
    """handler 문자열이 가리키는 함수 id. 못 찾으면 "" """
    base, h = _base(x), x["handler"]
    if "::" in h or h.count(".") >= 2 and h.rsplit(".", 1)[-1][:1].isupper():     # Java com.a.App::handle · .NET Asm::Ns.Cls::Method · Java 클래스 이름만
        parts = h.split("::")
        cls, name = (parts[-2], parts[-1]) if len(parts) > 1 else (parts[0], "handleRequest")
        got = g.methods.get((repo, cls.split(".")[-1], name)) or []
        return next((f for f in got if g.funcs[f]["file"].startswith(base)), got[0] if len(got) == 1 else "")
    name = h.rpartition(".")[2]
    for f in _files(g, repo, x):
        name = name or ("main" if f.endswith("__init__.py") else "")
        got = g.file_funcs.get((repo, f, name)) if name else None
        if got:
            return got[0]
        # exports.handler = middy(run) 처럼 감쌌거나 이름 없이 내보냈다 → event(또는 context) 를 첫 인자로 받는 함수
        own = [y for y in g.funcs_in_file(repo, f) if y["kind"] != "file" and y["params"][:1] and y["params"][0].split(":")[0].strip() in ("event", "context", "req", "request", "_event")]
        if own:
            return own[0]["id"]
    return ""
