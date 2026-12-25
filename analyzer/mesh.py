"""서비스 메시(Istio)의 정책이 이 요청에 로그인을 요구하는가.

  - RequestAuthentication 은 잘못된 토큰만 거절한다. 토큰이 아예 없는 요청은 통과한다.
  - 막는 것은 AuthorizationPolicy 다. ALLOW 정책이 하나라도 걸린 서비스는 규칙에 맞는 요청만 받고, 하나도 안 걸린 서비스는 전부 받는다.
  - DENY 정책의 notRequestPrincipals: ["*"] 는 '토큰 없는 요청은 거절'이다.
  - selector 가 없으면 그 네임스페이스 전체, istio-system 에 있으면 메시 전체에 걸린다.
"""
from __future__ import annotations

ROOT_NS = "istio-system"


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else []


def parse(doc: dict, rel: str, text: str) -> dict | None:
    """보안 정책 문서 하나 → {kind, name, ns, labels, action, rules, file, line}"""
    if not str(doc.get("apiVersion", "")).startswith("security.istio.io") or doc.get("kind") not in ("AuthorizationPolicy", "RequestAuthentication"):
        return None
    meta, spec = _d(doc.get("metadata")), _d(doc.get("spec"))
    at = text.find("name: " + str(meta.get("name")), max(0, text.find(str(doc["kind"]))))
    labels = _d(_d(spec.get("selector")).get("matchLabels"))
    return {"kind": doc["kind"], "name": str(meta.get("name") or ""), "ns": str(meta.get("namespace") or ""), "labels": sorted(str(v) for v in labels.values()),
            "refs": [str(_d(t).get("name")) for t in _l(spec.get("targetRefs"))], "action": str(spec.get("action") or "ALLOW").upper(),
            "rules": [_d(r) for r in _l(spec.get("rules"))], "file": rel, "line": text.count("\n", 0, at) + 1 if at > 0 else 1}


def _fits(patterns: list, value: str) -> bool:
    """정확히 · 앞(/a/*) · 뒤(*.pdf) · 아무거나(*) 넷 중 하나"""
    for p in map(str, patterns):
        if p in ("*", value) or p.endswith("*") and value.startswith(p[:-1]) or p.startswith("*") and value.endswith(p[1:]):
            return True
        if "{" in p:                                         # /a/{*}/b · /a/{**} (1.22 부터)
            ps, vs = p.strip("/").split("/"), value.strip("/").split("/")
            if "{**}" in ps and vs[:ps.index("{**}")] == ps[:ps.index("{**}")] or len(ps) == len(vs) and all(a in (b, "{*}") for a, b in zip(ps, vs)):
                return True
    return False


def _covers(rule: dict, method: str, path: str) -> bool:
    """이 규칙의 to 가 이 요청에 맞는가 (to 가 없으면 모든 요청)"""
    to = _l(rule.get("to"))
    if not to:
        return True
    for t in to:
        op = _d(_d(t).get("operation"))
        if op.get("paths") and not _fits(_l(op["paths"]), path) or op.get("notPaths") and _fits(_l(op["notPaths"]), path):
            continue
        if op.get("methods") and method and method != "ANY" and not _fits(_l(op["methods"]), method) or op.get("notMethods") and method and _fits(_l(op["notMethods"]), method):
            continue
        return True
    return False


def _asks(rule: dict) -> str:
    """이 규칙이 요구하는 것: "login" 사용자 토큰 · "peer" 메시 안의 서비스 · "ip" 정해 둔 주소 · "" 아무나"""
    got = set()
    src = [_d(_d(f).get("source")) for f in _l(rule.get("from"))]
    for s in src:
        got.add("login" if s.get("requestPrincipals") else "peer" if s.get("principals") or s.get("namespaces") or s.get("serviceAccounts") else
                "ip" if s.get("ipBlocks") or s.get("remoteIpBlocks") else "")
    keys = [str(_d(w).get("key", "")) for w in _l(rule.get("when")) if _l(_d(w).get("values"))]
    if any(k.startswith("request.auth.") for k in keys):
        return "login"
    if any(k.startswith(("source.principal", "source.namespace")) for k in keys):
        return "peer"
    if not got or "" in got:
        return ""
    return "login" if "login" in got else "peer" if "peer" in got else "ip"


def _on(p: dict, names: set, here: str) -> bool:
    """이 정책이 이 서비스에 걸리는가. here: 이 서비스로 요청을 보내는 설정이 든 폴더"""
    if p["labels"] or p["refs"]:
        return any(x.lower() in names for x in p["labels"] + p["refs"])
    return p["ns"] == ROOT_NS or here is not None and p["at"].rpartition("/")[0] == here


GATEWAY = frozenset(("ingressgateway", "istio-ingressgateway", "gateway", "istio-gateway"))      # 바깥 요청이 먼저 닿는 메시 게이트웨이의 라벨


def judge(policies: list, names: set, here: str | None, method: str, path: str) -> tuple:
    """(상태, 정책, 설명). 상태: REQUIRED 막는다 · OPEN 정책이 있는데도 이 요청은 그냥 지나간다 · "" 이 서비스와 관련된 정책이 없다"""
    mine = [p for p in policies if _on(p, names, here)]
    allow = [p for p in mine if p["kind"] == "AuthorizationPolicy" and p["action"] == "ALLOW"]
    for p in mine:
        if p["kind"] == "AuthorizationPolicy" and p["action"] == "CUSTOM" and any(_covers(r, method, path) for r in p["rules"]):
            return "REQUIRED", p, f"AuthorizationPolicy {p['name']} (CUSTOM: 바깥 인증 서버에 묻는다)"
        if p["kind"] == "AuthorizationPolicy" and p["action"] == "DENY":
            for r in p["rules"]:
                if _covers(r, method, path) and any("*" in _l(_d(_d(f).get("source")).get("notRequestPrincipals")) for f in _l(r.get("from"))):
                    return "REQUIRED", p, f"AuthorizationPolicy {p['name']} (DENY: 토큰 없는 요청을 거절)"
    if allow:
        hit = [(p, r) for p in allow for r in p["rules"] if _covers(r, method, path)]
        if not hit:
            return "REQUIRED", allow[0], f"AuthorizationPolicy {allow[0]['name']} 가 이 주소를 허용하지 않는다"
        free = next(((p, r) for p, r in hit if not _asks(r)), None)
        if free is None:
            what = {"login": "사용자 토큰이 있어야 한다", "peer": "메시 안의 정해 둔 서비스만 부를 수 있다", "ip": "정해 둔 IP 만 들어온다"}[_asks(hit[0][1])]
            return "REQUIRED", hit[0][0], f"AuthorizationPolicy {hit[0][0]['name']} (ALLOW: {what})"
        return "OPEN", free[0], f"AuthorizationPolicy {free[0]['name']} 에 누구인지 묻지 않고 이 주소를 허용하는 규칙이 있다"
    ra = next((p for p in mine if p["kind"] == "RequestAuthentication"), None)
    if ra:
        return "OPEN", ra, (f"RequestAuthentication {ra['name']} 는 잘못된 토큰만 거절한다. 토큰이 없는 요청을 막는 AuthorizationPolicy 가 이 서비스에는 없어 그대로 통과한다")
    return "", None, ""
