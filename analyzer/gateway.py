"""외부 경계(게이트웨이/프록시/Ingress) 라우트를 추출한다.

지원:
  - Spring Cloud Gateway (application*.yml / *.properties, 신/구 키 모두, 디스커버리 자동 라우트)
  - Zuul (zuul.routes.*)
  - nginx (location + proxy_pass, upstream, include, try_files) — 규칙은 nginxconf.py
  - Apache httpd (ProxyPass · JkMount + <Location>) — apache.py · Traefik (라우터 + 미들웨어 + 입구) — traefik.py
  - Kong declarative config (services/routes/plugins)
  - Kubernetes Ingress(인증 어노테이션), Gateway API HTTPRoute, Istio VirtualService, Service(LoadBalancer/NodePort)

라우트마다 붙는 것: auth 이 길에 걸린 인증 [이름], anon 인증이 있어도 그냥 지나가는 까닭, ip 정해 둔 IP 만, srv 주소를 서로 겨루는 묶음, headers 덮어쓰는 요청 헤더, line
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from . import apache, nginxconf, traefik
from .common import expand_dotted, load_yaml_docs, parse_properties, read_text, walk_files

WILDCARD = re.compile(r"(\*\*|/\*$|\.\*|\{.*\*\}|\(\.\*\))")


def _route(repo, file, kind, path, target, **extra) -> dict:
    path = str(path or "")
    return {
        "repo": repo, "file": file, "kind": kind, "path": path, "target": str(target or ""),
        "wildcard": bool(WILDCARD.search(path)) or path in ("/", ""),
        **extra,
    }


# ---------------- Spring Cloud Gateway / Zuul ----------------

def _find_route_lists(obj, trail=()):
    """중첩 dict 어디든 'routes' 리스트(아이템에 uri 존재)를 찾는다."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "routes" and isinstance(v, list) and any(isinstance(i, dict) and "uri" in i for i in v):
                yield trail + (k,), v
            else:
                yield from _find_route_lists(v, trail + (str(k),))
    elif isinstance(obj, list):
        for i in obj:
            yield from _find_route_lists(i, trail)


def _predicate_values(predicates, name: str) -> list[str]:
    values = []
    for p in predicates or []:
        if isinstance(p, str) and p.startswith(name + "="):
            values.extend(v.strip() for v in p.split("=", 1)[1].split(","))
        elif isinstance(p, dict) and p.get("name") == name:
            args = p.get("args") or {}
            values.extend(str(v) for v in (args.values() if isinstance(args, dict) else [args]))
    return values


def _find_key(obj, keys):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys:
                return v
            r = _find_key(v, keys)
            if r is not None:
                return r
    return None


def parse_spring(repo: str, rel: str, conf: dict) -> list[dict]:
    routes = []
    gw = _find_key(conf, {"gateway"}) or {}
    dflt = _find_key(gw, {"default-filters", "defaultFilters"}) or []
    dflt = [f if isinstance(f, str) else f.get("name", "") for f in (dflt if isinstance(dflt, list) else [])]
    for trail, items in _find_route_lists(conf):
        if "gateway" not in trail:
            continue
        for n, r in enumerate(items):
            if not isinstance(r, dict):
                continue
            preds = r.get("predicates") or []
            paths = _predicate_values(preds, "Path") or [""]
            filters = dflt + [f if isinstance(f, str) else f.get("name", "") for f in (r.get("filters") or [])]
            plain = all((str(x).split("=")[0] if isinstance(x, str) else str(_d(x).get("name"))) in ("Path", "Method") for x in preds)
            for p in paths:
                routes.append(_route(
                    repo, rel, "spring-cloud-gateway", p, r.get("uri"),
                    route_id=r.get("id", ""),
                    methods=",".join(_predicate_values(preds, "Method")),
                    hosts=",".join(_predicate_values(preds, "Host")),
                    filters=";".join(map(str, filters)),
                    srv=[repo, rel], order=[_int(r.get("order")), n], plain=plain,
                    headers={x.split("=", 1)[1].split(",")[0].strip().lower(): "" for x in map(str, filters) if x.startswith(("SetRequestHeader=", "RemoveRequestHeader="))},
                ))
    loc = _d(_d(_d(gw).get("discovery")).get("locator"))
    if str(loc.get("enabled", "")).lower() == "true":        # 등록된 서비스마다 /<서비스 이름>/** 라우트가 저절로 생긴다 (라우트에 적은 필터는 없다)
        routes.append(_route(repo, rel, "spring-cloud-gateway", "/{service}/**", "lb://*", route_id="(discovery locator)", methods="", hosts="",
                             filters=";".join(["StripPrefix=1", *map(str, dflt)]), srv=[repo, rel], order=[1 << 30, 0], plain=True, discovery=True))
    zuul = conf.get("zuul") if isinstance(conf, dict) else None
    if isinstance(zuul, dict) and isinstance(zuul.get("routes"), dict):
        for name, r in zuul["routes"].items():
            if isinstance(r, dict):
                routes.append(_route(repo, rel, "zuul", r.get("path"), r.get("url") or r.get("serviceId") or name,
                                     route_id=name, filters=f"strip-prefix={r.get('stripPrefix', 'default')}"))
            elif isinstance(r, str):
                routes.append(_route(repo, rel, "zuul", r, name, route_id=name))
    return routes


# ---------------- nginx ----------------

def parse_nginx(repo: str, rel: str, text: str) -> list[dict]:
    return nginx_routes(repo, {rel: text})


def nginx_routes(repo: str, texts: dict, shift: int = 0) -> list[dict]:
    """texts: 설정 파일 → 글. include 로 서로 이어진 것은 펼쳐서 읽는다. shift: 다른 파일 안에 든 설정(ConfigMap)이 시작하는 줄"""
    trees, used = nginxconf.expand({f: nginxconf.parse(t, f) for f, t in texts.items()})
    ups: dict = {}
    for t in trees.values():
        ups.update(nginxconf.upstreams(t))
    routes = []
    for rel, tree in trees.items():
        if rel in used:                                      # 다른 파일이 가져다 쓰는 조각: 그 파일에서 센다
            continue
        found = nginxconf.locations(tree, rel)
        locs = [nginxconf.handoff(x, found) for x in found if x.mod != "@"]
        rivals: dict = {}
        for x in locs:
            rivals.setdefault(x.server, []).append([x.mod, x.path, x.line + shift])
        for x in locs:
            for directive, target in ([] if x.internal else x.passes):
                host = re.sub(r"^\w+://", "", target).split("/")[0]
                resolved = ups.get(host) or ups.get(host.split(":")[0])
                routes.append(_route(
                    repo, x.file, "nginx", x.path, target,
                    match=x.mod, hosts=x.hosts, listen=x.listens,
                    upstream=",".join(resolved) if resolved else "", directive=directive, filters=";".join(x.auth),
                    wildcard=bool(x.mod in ("prefix", "^~") and x.path.endswith("/")) or bool(WILDCARD.search(x.path)),
                    auth=x.auth, ip=x.ip, any_ok=x.any_ok, headers=x.headers, line=x.line + shift, srv=[repo, *map(str, x.server)], locs=rivals[x.server], root=x.root,
                ))
    return routes


# ---------------- Apache httpd · Traefik ----------------

def apache_routes(repo: str, rel: str, text: str, jk: dict) -> list[dict]:
    routes = []
    for at, names, listen, got in apache.servers(text, jk):
        locs = [["~" if x["rx"] else "Prefix", x["path"], x["order"], x["under"]] for x in got]
        for x in got:
            if x["drop"]:                                    # ProxyPass /static ! : 넘기지 않는다
                continue
            st = x["state"]
            routes.append(_route(repo, rel, "apache", x["path"], x["target"], match="~" if x["rx"] else "Prefix", hosts=names, listen=listen, upstream=",".join(x["hosts"]),
                                 filters=";".join(st["auth"]), auth=st["auth"], ip=st["ip"], any_ok=st["any"], headers=st["hdr"], line=st["line"] or x["line"], order=x["order"],
                                 srv=[repo, rel, str(at)], locs=locs, base=x["base"]))
    return routes


def traefik_routes(repo: str, conf: traefik.Conf) -> list[dict]:
    routes = []
    for rel, line, name, p, how, target, auth, ip, order, strip, rule in conf.routes():
        cut = p[len(strip):] or "/" if strip and p.startswith(strip) else None
        hosts = ",".join(h.partition(")")[0].strip("`\"' ") for h in rule.split("Host(")[1:])
        routes.append(_route(repo, rel, "traefik", p, target, match="~" if how == "Regex" else how, route_id=name, hosts=hosts, filters=";".join(auth), auth=auth, ip=ip, line=line, order=order,
                             plain=not any(w in rule for w in ("Header", "Query", "Method(", "ClientIP(")), srv=[repo, "traefik", hosts], base=cut))
    return routes


# ---------------- Kong ----------------

KONG_AUTH = {"key-auth", "key-auth-enc", "jwt", "oauth2", "oauth2-introspection", "basic-auth", "hmac-auth", "ldap-auth", "ldap-auth-advanced", "openid-connect",
             "mtls-auth", "jwt-signer", "vault-auth", "session"}


def _kong_plugins(*lists) -> dict:
    """이름 → 설정. 뒤에 준 목록(더 좁은 자리)이 앞의 것을 대신한다. 꺼 둔 것(enabled: false)은 없는 것과 같다"""
    out = {}
    for ps in lists:
        for p in _l(ps):
            if p.get("name") and p.get("enabled", True) is not False:
                out[str(p["name"])] = _d(p.get("config"))
    return out


def _kong_auth(plugins: dict, consumers: dict) -> tuple:
    """(인증 플러그인 이름들, 그냥 지나가는 까닭). config.anonymous 가 있으면 자격 증명이 없어도 그 소비자로 통과한다"""
    names = [n for n in plugins if n in KONG_AUTH]
    who = {str(plugins[n].get("anonymous")) for n in names if plugins[n].get("anonymous")}
    if not names or len([n for n in names if plugins[n].get("anonymous")]) < len(names) or "request-termination" in plugins:
        return names, ""
    acl = plugins.get("acl")
    if acl is not None:                                      # 그룹 제한: 익명 소비자가 그 그룹에 들어 있지 않으면 막힌다
        groups = {str(g.get("group")) for w in who for g in _l(consumers.get(w, {}).get("acls"))}
        allow = {str(x) for x in (acl.get("allow") or acl.get("whitelist") or [])}
        if not groups & allow:
            return names, ""
    if who and all("request-termination" in _kong_plugins(consumers.get(w, {}).get("plugins")) for w in who):
        return names, ""
    return names, f"{'·'.join(names)} 의 anonymous 소비자({', '.join(sorted(who))}) — 자격 증명이 없어도 통과한다"


def parse_kong(repo: str, rel: str, doc: dict, text: str = "") -> list[dict]:
    routes = []
    consumers = {str(c.get(k)): c for c in _l(doc.get("consumers")) for k in ("username", "id", "custom_id") if c.get(k)}

    def ref(x):
        return str(x.get("name") or x.get("id") or "") if isinstance(x, dict) else str(x or "")
    top = _l(doc.get("plugins"))
    everywhere = [p for p in top if not p.get("service") and not p.get("route") and not p.get("consumer")]
    svcs = _l(doc.get("services"))
    loose = {}                                               # routes: 를 services 밖에 따로 적고 service 로 가리키는 모양
    for r in _l(doc.get("routes")):
        loose.setdefault(ref(r.get("service")), []).append(r)
    for svc in svcs:
        target = svc.get("url") or f"{svc.get('protocol', 'http')}://{svc.get('host', '')}:{svc.get('port', '')}{svc.get('path', '')}"
        for r in _l(svc.get("routes")) + loose.get(ref(svc), []):
            plugins = _kong_plugins(everywhere, [p for p in top if ref(p.get("service")) == ref(svc) and p.get("service")], svc.get("plugins"),
                                    [p for p in top if p.get("route") and ref(p["route"]) == ref(r)], r.get("plugins"))
            auth, anon = _kong_auth(plugins, consumers)
            rm = _d(_d(plugins.get("request-transformer")).get("remove")).get("headers") or []
            for p in r.get("paths") or [""]:
                routes.append(_route(repo, rel, "kong", p, target, route_id=r.get("name", ""),
                                     methods=",".join(map(str, r.get("methods") or [])),
                                     hosts=",".join(map(str, r.get("hosts") or [])),
                                     filters=";".join(plugins), strip_path=r.get("strip_path", True),
                                     auth=auth, anon=anon, ip="ip-restriction" in plugins, headers={str(h).lower(): "" for h in rm},
                                     line=_line_of(text, str(r.get("name") or p), str(p)), srv=[repo, rel]))
    return routes


def _line_of(text: str, *words) -> int:
    """설정 글에서 이 라우트가 적힌 줄 (이름을 먼저 찾고, 그 뒤의 주소). 모르면 0"""
    at = 0
    for w in words:
        k = text.find(w, at) if w else -1
        if k < 0:
            break
        at = k
    return text.count("\n", 0, at) + 1 if at else 0


# ---------------- Kubernetes ----------------

def _d(v) -> dict:
    """헬름 템플릿의 {{ … }} 를 읽으면 표가 와야 할 자리에 문자열이 온다 → 빈 표로 본다"""
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _int(v) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


# Ingress 어노테이션으로 거는 인증. 컨트롤러마다 앞말이 다르므로 / 뒤의 이름으로 본다
_ING_AUTH = ("auth-url", "auth-type", "auth-tls-secret", "auth-signin", "auth-jwks-uri", "jwks-uri", "auth-idp-oidc", "auth-idp-cognito", "forward-auth-address")
_ING_IP = ("whitelist-source-range", "allowlist-source-range", "denylist-source-range", "inbound-cidrs")


def _ingress_auth(ann: dict) -> tuple:
    auth, ip = [], False
    for k, v in ann.items():
        what, v = str(k).rsplit("/", 1)[-1], str(v)
        if what in _ING_AUTH and v.strip().lower() not in ("", "none", "false", "off") or \
                what in ("configuration-snippet", "server-snippet", "location-snippets") and any(w in v for w in ("auth_request ", "auth_basic ", "auth_jwt ")):
            auth.append(f"{what}={v.split(chr(10))[0][:80]}")
        elif what in ("router.middlewares", "plugins") and re.search(r"(?i)auth|jwt|oidc|sso|login|key", v):
            auth.append(f"{what}={v[:80]}")
        ip |= what in _ING_IP
    return auth, ip


def parse_k8s(repo: str, rel: str, doc: dict, text: str = "") -> list[dict]:
    kind = doc.get("kind")
    meta = _d(doc.get("metadata"))
    spec = _d(doc.get("spec"))
    routes = []
    here = rel.rsplit("/", 1)[0] if "/" in rel else ""       # 같은 폴더의 Ingress 끼리 주소를 겨룬다 (overlays/dev 와 overlays/prod 는 따로)
    if kind == "Ingress":
        ann = _d(meta.get("annotations"))
        cls = spec.get("ingressClassName") or ann.get("kubernetes.io/ingress.class", "")
        auth, ip = _ingress_auth(ann)
        for rule in _l(spec.get("rules")):
            host = rule.get("host", "*")
            for p in _l(_d(rule.get("http")).get("paths")):
                be = _d(p.get("backend"))
                svc = _d(be.get("service"))
                name = svc.get("name") or be.get("serviceName", "")
                port = _d(svc.get("port")).get("number") or _d(svc.get("port")).get("name") or be.get("servicePort", "")
                routes.append(_route(repo, rel, "k8s-ingress", p.get("path", "/"), f"{name}:{port}",
                                     route_id=meta.get("name", ""), hosts=host, match=p.get("pathType", ""),
                                     ingress_class=cls, filters=";".join(auth), auth=auth, ip=ip,
                                     line=_line_of(text, str(meta.get("name") or ""), str(p.get("path", "/"))), srv=[repo, here, str(host)]))
    elif kind == "HTTPRoute":                                # Gateway API
        for rule in _l(spec.get("rules")):
            fl = [str(_d(f.get("extensionRef")).get("name") or f.get("type") or "") for f in _l(rule.get("filters"))]
            for m in _l(rule.get("matches")) or [{}]:
                for be in _l(rule.get("backendRefs")):
                    pv = _d(m.get("path"))
                    routes.append(_route(repo, rel, "k8s-httproute", pv.get("value", "/"), f"{be.get('name', '')}:{be.get('port', '')}", route_id=meta.get("name", ""),
                                         hosts=",".join(map(str, spec.get("hostnames") or [])), match="Exact" if pv.get("type") == "Exact" else "Prefix", methods=str(m.get("method") or ""),
                                         filters=";".join(fl), line=_line_of(text, str(meta.get("name") or ""), str(pv.get("value", "/"))), srv=[repo, here, meta.get("name", "")]))
    elif kind == "VirtualService" and str(doc.get("apiVersion", "")).startswith("networking.istio.io") and _l(spec.get("gateways") or ["mesh"]) != ["mesh"]:
        for n, rule in enumerate(_l(spec.get("http"))):          # 위에서부터 먼저 맞는 규칙이 맡는다
            to = next((str(_d(_d(x).get("destination")).get("host") or "") for x in _l(rule.get("route"))), "")
            port = next((_d(_d(_d(x).get("destination")).get("port")).get("number") or "" for x in _l(rule.get("route"))), "")
            for m in _l(rule.get("match")) or [{}]:
                uri = _d(m.get("uri"))
                exact, pre = uri.get("exact"), str(uri.get("prefix") or "/").rstrip("/")
                p = str(exact) if exact else _fixed(str(uri["regex"])).rstrip("/") + "/**" if uri.get("regex") else pre + "/**"
                rw = _d(rule.get("rewrite")).get("uri")
                if to:
                    routes.append(_route(repo, rel, "istio-virtualservice", p, f"{to}:{port}", route_id=meta.get("name", ""), hosts=",".join(map(str, spec.get("hosts") or [])),
                                         methods=str(_d(m.get("method")).get("exact") or ""), filters=f"RewritePath={pre or '/'}, {rw}" if rw else "", order=[n, 0],
                                         plain=not uri.get("regex") and not set(m) - {"uri", "method", "name"}, srv=[repo, here, str(meta.get("name") or "")],
                                         line=_line_of(text, str(meta.get("name") or ""), str(exact or uri.get("prefix") or uri.get("regex") or "/"))))
    elif kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort"):
        ports = ",".join(str(p.get("port")) for p in _l(spec.get("ports")))
        ann = " ".join(f"{k}={v}" for k, v in _d(meta.get("annotations")).items()).lower()
        routes.append(_route(repo, rel, f"k8s-service-{spec['type']}", "/", meta.get("name", ""), route_id=meta.get("name", ""), listen=ports,
                             ip="internal" in ann or bool(spec.get("loadBalancerSourceRanges")), line=_line_of(text, "type: " + str(spec["type"]))))
    return routes


# ---------------- 실행 ----------------

def scan_repo_routes(repo_dir: Path, root: Path) -> list[dict]:
    repo = repo_dir.relative_to(root).as_posix()
    routes, ngx, httpd, jk, tf = [], {}, {}, {}, traefik.Conf()
    for f in walk_files(repo_dir):
        try:
            rel = f.relative_to(repo_dir).as_posix()
            if _nginx_file(rel):
                text = read_text(f) or ""
                if text and len(text) < 2_000_000:
                    (httpd if apache.looks(text) else ngx)[rel] = text
                continue
            if f.name.lower().endswith("workers.properties"):
                jk.update(apache.workers(read_text(f) or ""))
            routes += _file_routes(repo, rel, f, tf)
        except (AttributeError, TypeError, ValueError, KeyError) as e:      # 모양이 이상한 설정 파일 하나가 레포 전체를 막지 않게
            print(f"[gateway]   {repo}/{f.relative_to(repo_dir).as_posix()} 라우트를 읽지 못함: {e}")
    if any("location" in t and "_pass" in t for t in ngx.values()):
        try:
            routes += nginx_routes(repo, ngx)
        except (AttributeError, TypeError, ValueError, KeyError, IndexError, RecursionError) as e:
            print(f"[gateway]   {repo}: nginx 설정을 읽지 못함: {e}")
    try:
        for rel, text in httpd.items():
            routes += apache_routes(repo, rel, text, jk)
        routes += traefik_routes(repo, tf)
    except (AttributeError, TypeError, ValueError, KeyError, IndexError, RecursionError) as e:
        print(f"[gateway]   {repo}: 프록시 설정을 읽지 못함: {e}")
    return routes


def _nginx_file(rel: str) -> bool:
    low = rel.lower()
    base = low.rsplit("/", 1)[-1]
    return base.endswith((".conf", ".nginx", ".vhost")) or ".conf." in base or "/sites-available/" in low or "/sites-enabled/" in low


def _file_routes(repo: str, rel: str, f: Path, tf: traefik.Conf) -> list[dict]:
    routes = []
    low = f.name.lower()
    if low.endswith((".yml", ".yaml")):
        text = read_text(f)
        if not text:
            return routes
        tr = "raefik" in text or "entryPoints" in text or "http:" in text and ("routers:" in text and "rule:" in text or "middlewares:" in text)
        for doc in load_yaml_docs(text):
            if not isinstance(doc, dict) or tr and tf.add(rel, doc, text, _line_of) and "apiVersion" in doc:
                continue
            if "apiVersion" in doc and "kind" in doc:
                if doc.get("kind") == "ConfigMap":           # 배포 설정에 통째로 든 nginx.conf
                    for v in _d(doc.get("data")).values():
                        if isinstance(v, str) and "location" in v and "_pass" in v:
                            at = text.find(v.strip().split("\n")[0])
                            routes += nginx_routes(repo, {rel: v}, text.count("\n", 0, max(0, at)))
                routes += parse_k8s(repo, rel, doc, text)
            elif "_format_version" in doc or ("services" in doc and "kong" in rel.lower()):
                routes += parse_kong(repo, rel, doc, text)
            elif "gateway" in text or "zuul" in text:
                routes += [{**r, "line": _line_of(text, "discovery") if r.get("discovery") else _line_of(text, r.get("route_id") or r["path"], r["path"])}
                           for r in parse_spring(repo, rel, expand_dotted(doc))]
    elif low.endswith(".properties") and ("gateway" in low or low.startswith(("application", "bootstrap"))):
        text = read_text(f) or ""
        if "gateway" in text or "zuul" in text:
            routes += parse_spring(repo, rel, parse_properties(text))
    return routes


# ---------------- 어느 라우트가 이 주소를 맡는가 ----------------

def _fixed(p: str) -> str:
    """주소에서 와일드카드나 정규식이 나오기 전까지의 글자 그대로인 부분"""
    for i, ch in enumerate(p):
        if ch in "*($" or p.startswith((".*", "{service}"), i) or ch == "{" and p[i + 1:].partition("}")[0].endswith("*"):
            return p[:i]
    return p


def outer_path(r: dict, base: str, path: str) -> str:
    """서비스가 받는 주소(path) → 바깥에서 부르는 주소. base: 이 라우트가 서비스로 넘길 때의 앞부분"""
    rp = "" if r.get("match") in ("~", "~*") else _fixed(r["path"] or "/").rstrip("/")
    bp = (base or "/").rstrip("/")
    rest = path[len(bp):] if bp and path.startswith(bp) else path
    return (rp + ("/" + rest.lstrip("/") if rest.strip("/") else "")) or "/"


_VAR = re.compile(r"\{[^{}]*\}|<[^<>]*>|:\w+|\[[^\[\]]*\]")


def served(r: dict, group: list, path: str, method: str = "", free: bool = False) -> bool:
    """같은 서버의 라우트들(group) 가운데 이 주소의 요청을 실제로 맡는 것이 r 인가. 알 수 없으면 맡는다고 본다.
    free: 주소의 마지막 값을 부르는 쪽이 마음대로 정한다 → 정규식 location 에 걸리는 값(a.csv)도 넣어 본다"""
    tries = {_VAR.sub(v, path) for v in ("1", "a")}
    if r["kind"] == "nginx":
        locs = [_loc(m, p, ln) for m, p, ln in r.get("locs") or []]
        if free:
            tries |= {t for x in locs if x.mod in ("~", "~*") for v in [nginxconf.rx_tail(x.path)] if v for t in ["/".join([*_VAR.sub("a", path).split("/")[:-1], "a" + v])] if nginxconf.rx_hit(x.path, t)}
        return not locs or any((got := nginxconf.pick(locs, t)) is None or got.line == r.get("line") and got.path == r["path"] for t in tries)
    meth = method.upper() if method.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE") else ""

    def takes(x):
        ms = {m for m in str(x.get("methods") or "").upper().split(",") if m}
        return not ms or not meth or meth in ms
    if r["kind"] == "apache":                                # 차례대로 놓인 것 가운데 처음 맞는 것이 맡는다
        return any(next((o for m, p, o, top in sorted(r["locs"], key=lambda x: x[2]) if _hit(m, p, t) and _hit("Prefix", top, t)), None) == r["order"] for t in tries)
    if r["kind"] == "traefik":
        first = [next((x for x in sorted(group, key=lambda x: x["order"]) if x["plain"] and _hit(x["match"], x["path"], t) or x is r), r) for t in tries]
        return any((x["order"], x["path"]) == (r["order"], r["path"]) or x["route_id"] == r["route_id"] for x in first)
    if r["kind"] in ("spring-cloud-gateway", "istio-virtualservice"):
        for x in sorted(group, key=lambda x: x.get("order") or [0, 0]):
            if (x.get("order"), x["path"]) == (r.get("order"), r["path"]):
                return True
            if x.get("plain") and x["path"] and not x.get("discovery") and takes(x) and (not x.get("methods") or meth) and any(_ant(x["path"], t) for t in tries):
                return False
        return True
    if r["kind"] in ("kong", "k8s-ingress", "k8s-httproute"):
        def rank(x):
            return (x.get("match") == "Exact", bool(x.get("hosts")) + bool(x.get("methods")) if x["kind"] == "kong" else 0, len(str(x["path"]).rstrip("/")))

        def fits(x, t):
            p = str(x["path"] or "/")
            if any(c in p for c in "(*[~$\\"):                # 정규식 주소는 겨루지 않는다
                return False
            return t == p if x.get("match") == "Exact" else t == p.rstrip("/") or t.startswith(p.rstrip("/") + "/") or x["kind"] == "kong" and t.startswith(p)
        rivals = [x for x in group if x is not r and takes(x) and (not x.get("methods") or meth) and str(x.get("hosts") or "") == str(r.get("hosts") or "") and rank(x) > rank(r)]
        return any(not any(fits(x, t) for x in rivals) for t in tries)
    return True


def _loc(m, p, line=0):
    return nginxconf.Loc(m, p, [], False, False, {}, [], False, line, "", (), "", "")


def _hit(mod: str, p: str, t: str) -> bool:
    """정규식 · 똑같은 주소 · 앞부분"""
    if mod == "~":
        return nginxconf.rx_hit(p, t)
    p = str(p or "/").rstrip("/")
    return t == p or mod != "Exact" and t.startswith(p + "/")


def covers(r: dict, path: str) -> bool:
    """겨루는 상대를 빼고 보면 이 라우트의 주소 모양이 이 주소를 덮는가"""
    t = _VAR.sub("a", path)
    if r["kind"] == "nginx":
        return nginxconf.pick([_loc(r.get("match") or "prefix", r["path"])], t) is not None
    if r["kind"] in ("spring-cloud-gateway", "istio-virtualservice"):
        return _ant(r["path"], t)
    return _hit(r.get("match") or "", r["path"], t)


def other_case(r: dict, group: list, path: str):
    """대소문자를 가리지 않는 앱 앞의 프록시(nginx · Apache): 글자 하나를 대문자로 바꾼 주소를 맡는 라우트 → [(바꾼 주소, 라우트)]"""
    segs = path.split("/")
    for i, s in enumerate(segs):
        if s[:1].isalpha() and s.isascii() and s == s.lower():
            t = "/".join(segs[:i] + [s.capitalize()] + segs[i + 1:])
            x = next((x for x in group if served(x, group, t) and covers(x, t)), None)
            if x:
                yield t, x


def _ant(pattern: str, path: str) -> bool:
    """스프링의 주소 모양(/a/**, /a/{x}/b)에 맞는가"""
    ps, xs = [x for x in pattern.split("/") if x], [x for x in path.split("/") if x]
    for n, p in enumerate(ps):
        if p == "**" or p.startswith("{*"):
            return True
        if n >= len(xs) or not (p == "*" or p.startswith("{") or p == xs[n] or "*" in p and xs[n].startswith(p.split("*")[0])):
            return False
    return len(ps) == len(xs)


def run_gateway(root: Path, out_dir: Path, repos: list[Path] | None = None) -> list[dict]:
    from .repos import find_repos
    repos = repos or find_repos(root)
    routes = []
    for r in repos:
        routes += scan_repo_routes(r, root)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "routes.json").write_text(json.dumps(routes, ensure_ascii=False, indent=2), encoding="utf-8")
    cols = ["repo", "file", "kind", "route_id", "path", "methods", "hosts", "target", "upstream",
            "filters", "anon", "wildcard", "match", "listen", "ingress_class", "line"]
    with open(out_dir / "routes.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(routes)
    by_kind: dict[str, int] = {}
    for r in routes:
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
    print(f"[gateway] 라우트 {len(routes)}개 추출: {by_kind}")
    wild = [r for r in routes if r["wildcard"]]
    print(f"[gateway] 와일드카드 라우트 {len(wild)}개 (내부 엔드포인트 과다 노출 후보)")
    for r in wild[:20]:
        print(f"   {r['kind']:22} {r['path']:30} -> {r['target']}  ({r['repo']}/{r['file']})")
    return routes
