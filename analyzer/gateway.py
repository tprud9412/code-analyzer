"""외부 경계(게이트웨이/프록시/Ingress) 라우트를 추출한다.

지원:
  - Spring Cloud Gateway (application*.yml / *.properties, 신/구 키 모두)
  - Zuul (zuul.routes.*)
  - nginx (location + proxy_pass, upstream)
  - Kong declarative config (services/routes)
  - Kubernetes Ingress, Service(LoadBalancer/NodePort)
"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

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
        for r in items:
            if not isinstance(r, dict):
                continue
            preds = r.get("predicates") or []
            paths = _predicate_values(preds, "Path") or [""]
            filters = dflt + [f if isinstance(f, str) else f.get("name", "") for f in (r.get("filters") or [])]
            for p in paths:
                routes.append(_route(
                    repo, rel, "spring-cloud-gateway", p, r.get("uri"),
                    route_id=r.get("id", ""),
                    methods=",".join(_predicate_values(preds, "Method")),
                    hosts=",".join(_predicate_values(preds, "Host")),
                    filters=";".join(map(str, filters)),
                ))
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

_NGX_UPSTREAM = re.compile(r"upstream\s+(\S+)\s*\{([^}]*)\}", re.S)
_NGX_SERVER_ADDR = re.compile(r"^\s*server\s+([^;\s]+)", re.M)
_NGX_LOCATION = re.compile(r"location\s+(=|~\*?|\^~)?\s*([^\s{]+)\s*\{")
_NGX_PROXY = re.compile(r"(proxy_pass|grpc_pass|fastcgi_pass|uwsgi_pass)\s+([^;]+);")
_NGX_SERVER_NAME = re.compile(r"server_name\s+([^;]+);")
_NGX_LISTEN = re.compile(r"listen\s+([^;]+);")


def _semi_findall(rx, text: str) -> list:
    """`지시어 값;` 정규식을 ';' 로 끝나는 조각마다 적용 (원래 findall 과 같은 결과).
    ([^;]+); 는 ';' 를 넘지 않으므로 매칭은 항상 한 조각 안에 있다 — ';' 로 끝나지 않는 꼬리(매칭 불가)를
    지시어 이름마다 끝까지 다시 훑던 2차 시간 문제를 없앤다 (길이 상한 없이)"""
    out = []
    end = text.rfind(";")
    if end < 0:
        return out
    start = 0
    while start <= end:
        j = text.find(";", start)
        out += rx.findall(text, start, j + 1)
        start = j + 1
    return out


def _block_end(text: str, start: int) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def parse_nginx(repo: str, rel: str, text: str) -> list[dict]:
    text = re.sub(r"#[^\n]*", "", text)
    upstreams = {m.group(1): _NGX_SERVER_ADDR.findall(m.group(2)) for m in _NGX_UPSTREAM.finditer(text)}
    server_names = ",".join(n.strip() for n in _semi_findall(_NGX_SERVER_NAME, text))
    listens = ",".join(l.strip() for l in _semi_findall(_NGX_LISTEN, text))
    routes = []
    auth_re = re.compile(r"\b(auth_request|auth_basic|auth_jwt)\s+([^;]+);")
    loc_spans = [(m.start(), _block_end(text, m.end() - 1)) for m in _NGX_LOCATION.finditer(text)]
    outside, pos = [], 0
    for a, b in sorted(loc_spans):
        if a >= pos:
            outside.append(text[pos:a])
            pos = b + 1
    outside = "".join(outside) + text[pos:]
    server_auth = [f"{d}={v.strip()}" for d, v in _semi_findall(auth_re, outside) if v.strip() != "off"]
    for m in _NGX_LOCATION.finditer(text):
        body = text[m.end() - 1:_block_end(text, m.end() - 1)]
        loc_auth = [f"{d}={v.strip()}" for d, v in _semi_findall(auth_re, body)]
        auth = [a for a in loc_auth if not a.endswith("=off")] if loc_auth else server_auth
        for directive, target in _semi_findall(_NGX_PROXY, body):
            target = target.strip()
            host = re.sub(r"^\w+://", "", target).split("/")[0]
            resolved = upstreams.get(host) or upstreams.get(host.split(":")[0])
            path = m.group(2)
            routes.append(_route(
                repo, rel, "nginx", path, target,
                match=m.group(1) or "prefix", hosts=server_names, listen=listens,
                upstream=",".join(resolved) if resolved else "", directive=directive, filters=";".join(auth),
                wildcard=bool(m.group(1) in (None, "^~") and path.endswith("/")) or bool(WILDCARD.search(path)),
            ))
    return routes


# ---------------- Kong ----------------

def parse_kong(repo: str, rel: str, doc: dict) -> list[dict]:
    routes = []
    for svc in doc.get("services") or []:
        if not isinstance(svc, dict):
            continue
        target = svc.get("url") or f"{svc.get('protocol', 'http')}://{svc.get('host', '')}:{svc.get('port', '')}{svc.get('path', '')}"
        plugins = [p.get("name") for p in (svc.get("plugins") or []) if isinstance(p, dict)]
        for r in svc.get("routes") or []:
            if not isinstance(r, dict):
                continue
            rplugins = plugins + [p.get("name") for p in (r.get("plugins") or []) if isinstance(p, dict)]
            for p in r.get("paths") or [""]:
                routes.append(_route(repo, rel, "kong", p, target, route_id=r.get("name", ""),
                                     methods=",".join(r.get("methods") or []),
                                     hosts=",".join(r.get("hosts") or []),
                                     filters=";".join(filter(None, rplugins)),
                                     strip_path=r.get("strip_path", True)))
    return routes


# ---------------- Kubernetes ----------------

def _d(v) -> dict:
    """헬름 템플릿의 {{ … }} 를 읽으면 표가 와야 할 자리에 문자열이 온다 → 빈 표로 본다"""
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def parse_k8s(repo: str, rel: str, doc: dict) -> list[dict]:
    kind = doc.get("kind")
    meta = _d(doc.get("metadata"))
    spec = _d(doc.get("spec"))
    routes = []
    if kind == "Ingress":
        cls = spec.get("ingressClassName") or _d(meta.get("annotations")).get("kubernetes.io/ingress.class", "")
        for rule in _l(spec.get("rules")):
            host = rule.get("host", "*")
            for p in _l(_d(rule.get("http")).get("paths")):
                be = _d(p.get("backend"))
                svc = _d(be.get("service"))
                name = svc.get("name") or be.get("serviceName", "")
                port = _d(svc.get("port")).get("number") or _d(svc.get("port")).get("name") or be.get("servicePort", "")
                routes.append(_route(repo, rel, "k8s-ingress", p.get("path", "/"), f"{name}:{port}",
                                     route_id=meta.get("name", ""), hosts=host, match=p.get("pathType", ""),
                                     ingress_class=cls))
    elif kind == "Service" and spec.get("type") in ("LoadBalancer", "NodePort"):
        ports = ",".join(str(p.get("port")) for p in _l(spec.get("ports")))
        routes.append(_route(repo, rel, f"k8s-service-{spec['type']}", "/", meta.get("name", ""),
                             route_id=meta.get("name", ""), listen=ports))
    return routes


# ---------------- 실행 ----------------

def scan_repo_routes(repo_dir: Path, root: Path) -> list[dict]:
    repo = repo_dir.relative_to(root).as_posix()
    routes = []
    for f in walk_files(repo_dir):
        try:
            routes += _file_routes(repo, repo_dir, f)
        except (AttributeError, TypeError, ValueError, KeyError) as e:      # 모양이 이상한 설정 파일 하나가 레포 전체를 막지 않게
            print(f"[gateway]   {repo}/{f.relative_to(repo_dir).as_posix()} 라우트를 읽지 못함: {e}")
    return routes


def _file_routes(repo: str, repo_dir: Path, f: Path) -> list[dict]:
    routes = []
    low = f.name.lower()
    rel = f.relative_to(repo_dir).as_posix()
    if low.endswith((".yml", ".yaml")):
        text = read_text(f)
        if not text:
            return routes
        for doc in load_yaml_docs(text):
            if not isinstance(doc, dict):
                continue
            if "apiVersion" in doc and "kind" in doc:
                routes += parse_k8s(repo, rel, doc)
            elif "_format_version" in doc or ("services" in doc and "kong" in rel.lower()):
                routes += parse_kong(repo, rel, doc)
            elif "gateway" in text or "zuul" in text:
                routes += parse_spring(repo, rel, expand_dotted(doc))
    elif low.endswith(".properties") and ("gateway" in low or low.startswith(("application", "bootstrap"))):
        text = read_text(f) or ""
        if "gateway" in text or "zuul" in text:
            routes += parse_spring(repo, rel, parse_properties(text))
    elif low.endswith(".conf") or low == "nginx.conf" or ".conf." in low:
        text = read_text(f) or ""
        if "location" in text and "_pass" in text:
            routes += parse_nginx(repo, rel, text)
    return routes


def run_gateway(root: Path, out_dir: Path, repos: list[Path] | None = None) -> list[dict]:
    from .repos import find_repos
    repos = repos or find_repos(root)
    routes = []
    for r in repos:
        routes += scan_repo_routes(r, root)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "routes.json").write_text(json.dumps(routes, ensure_ascii=False, indent=2), encoding="utf-8")
    cols = ["repo", "file", "kind", "route_id", "path", "methods", "hosts", "target", "upstream",
            "filters", "wildcard", "match", "listen", "ingress_class"]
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
