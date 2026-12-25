"""Traefik 설정을 읽는다: 라우터마다 어느 서비스로 넘기고 어떤 미들웨어(인증)를 지나는가.

  - 라우터가 적히는 곳: docker compose 의 labels · 동적 설정 파일(http.routers) · 쿠버네티스 IngressRoute
  - 입구(entryPoints)에 건 미들웨어는 그 입구로 들어오는 모든 라우터의 앞에 붙는다 (정적 설정 파일이나 명령줄 인자)
  - 여러 라우터가 맞으면 priority 가 큰 것, 같으면 규칙이 긴 것이 이긴다
"""
from __future__ import annotations

AUTH = {"basicauth", "digestauth", "forwardauth"}
IP = {"ipwhitelist", "ipallowlist"}


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _l(v) -> list:
    return v if isinstance(v, list) else [v] if v else []


def _put(tree: dict, key: str, val) -> None:
    """a.b[0].c=1 → {"a": {"b": {"c": 1}}} (점으로 이은 이름은 대소문자를 가리지 않는다)"""
    ws = [w.partition("[")[0].lower() for w in key.split(".")]
    for w in ws[:-1]:
        nxt = tree.setdefault(w, {})
        if not isinstance(nxt, dict):
            nxt = tree[w] = {}
        tree = nxt
    tree[ws[-1]] = val


def _lower(v):
    """설정 파일의 이름은 대소문자를 가리지 않는다 (라우터·미들웨어에 붙인 이름도 소문자로 맞춘다)"""
    if isinstance(v, dict):
        return {str(k).lower(): _lower(x) for k, x in v.items()}
    return [_lower(x) for x in v] if isinstance(v, list) else v


def labels(s: dict) -> dict:
    """compose 서비스의 labels(목록이나 표) → 나무"""
    tree: dict = {}
    for src in (s.get("labels"), _d(s.get("deploy")).get("labels")):
        for x in (src.items() if isinstance(src, dict) else [str(i).partition("=")[::2] for i in _l(src)]):
            if str(x[0]).lower().startswith("traefik."):
                _put(tree, str(x[0]), x[1])
    return _d(tree.get("traefik"))


def paths(rule: str) -> list:
    """규칙 글 → [(주소, 모양)]. 모양: Exact · Prefix · Regex. 주소를 가리지 않는 규칙이면 [("/", "Prefix")]"""
    out, t = [], rule
    for w, how in (("PathPrefix(", "Prefix"), ("PathRegexp(", "Regex"), ("Path(", "Exact")):
        at = t.find(w)
        while at >= 0:
            neg = t[:at].rstrip().endswith("!")
            for lit in t[at + len(w):].partition(")")[0].split(","):
                p = lit.strip().strip("`\"'")
                if p and not neg:
                    out.append((p, how))
            t = t[:at] + t[at + len(w):]
            at = t.find(w)
    return out or [("/", "Prefix")]


def kind(m: dict, known: dict, depth: int = 0) -> tuple:
    """미들웨어 정의 → (인증인가, IP 제한인가)"""
    a = i = False
    for k, v in _d(m).items():
        k = k.lower()
        if k == "chain" and depth < 4:
            for n in _l(_d(v).get("middlewares")):
                n = str(n.get("name") if isinstance(n, dict) else n)
                x, y = kind(known.get(n.partition("@")[0].lower(), {}), known, depth + 1)
                a, i = a or x, i or y
        elif k == "plugin":
            a |= any(w in " ".join(map(str, _d(v))).lower() for w in ("jwt", "oidc", "auth", "keycloak"))
        a |= k in AUTH
        i |= k in IP
    return a, i


class Conf:
    """저장소 하나의 Traefik 설정을 모은 것"""

    def __init__(self):
        self.mids, self.entry, self.routers = {}, {}, []     # 이름 → 정의, 입구 → [미들웨어], [(파일, 줄, 이름, 라우터, 대상)]

    def add(self, rel: str, doc: dict, text: str, line_of) -> bool:
        """설정 문서 하나를 읽어 넣는다. Traefik 과 상관없으면 False"""
        got = False
        if doc.get("kind") in ("IngressRoute", "Middleware") and "traefik" in str(doc.get("apiVersion", "")):
            meta, spec = _d(doc.get("metadata")), _d(doc.get("spec"))
            if doc["kind"] == "Middleware":
                self.mids[str(meta.get("name", "")).lower()] = spec
            for r in _l(spec.get("routes")) if doc["kind"] == "IngressRoute" else ():
                r = _d(r)
                self.routers.append((rel, line_of(text, str(meta.get("name") or ""), str(r.get("match") or "")), str(meta.get("name", "")),
                                     {"rule": str(r.get("match") or ""), "priority": r.get("priority"), "entrypoints": _l(spec.get("entryPoints")),
                                      "middlewares": [str(_d(m).get("name", "")) for m in _l(r.get("middlewares"))]},
                                     next((f"{_d(s).get('name', '')}:{_d(s).get('port', '')}" for s in _l(r.get("services"))), "")))
            return True
        for sname, s in _d(doc.get("services")).items():
            t = labels(_d(s))
            http = _d(t.get("http"))
            for n, m in _d(http.get("middlewares")).items():
                self.mids[n] = m
            ports = [str(_d(_d(_d(v).get("loadbalancer")).get("server")).get("port") or "") for v in _d(http.get("services")).values()]
            for n, r in _d(http.get("routers")).items():
                self.routers.append((rel, line_of(text, f"routers.{n}"), n, {**_d(r), "middlewares": str(_d(r).get("middlewares") or "").split(","), "entrypoints": str(_d(r).get("entrypoints") or "").split(",")},
                                     f"http://{sname}:{next((p for p in ports if p), '')}"))
                got = True
            if "traefik" in str(_d(s).get("image", "")):
                for c in _l(_d(s).get("command")):           # --entrypoints.web.http.middlewares=auth@file
                    k, _, v = str(c).lstrip("-").partition("=")
                    ws = k.lower().split(".")
                    if len(ws) >= 4 and ws[0] == "entrypoints" and ws[2:4] == ["http", "middlewares"]:
                        self.entry[ws[1]] = v.split(",")
                        got = True
        low = _lower(doc)
        for n, e in _d(low.get("entrypoints")).items():
            ms = _l(_d(_d(e).get("http")).get("middlewares"))
            if ms:
                self.entry[n] = [str(m) for m in ms]
            got = True
        http = _d(low.get("http"))
        if _d(http.get("routers")) or _d(http.get("middlewares")):
            got = True
            for n, m in _d(http.get("middlewares")).items():
                self.mids[n] = m
            for n, r in _d(http.get("routers")).items():
                sv = _d(_d(http.get("services")).get(str(_d(r).get("service", "")).partition("@")[0].lower()))
                urls = [str(_d(u).get("url", "")) for u in _l(_d(sv.get("loadbalancer")).get("servers"))]
                self.routers.append((rel, line_of(text, n), n, {**_d(r), "middlewares": [str(m) for m in _l(_d(r).get("middlewares"))]}, urls[0] if urls else str(_d(r).get("service", "")).partition("@")[0]))
        return got

    def routes(self):
        """[(파일, 줄, 이름, 주소, 모양, 대상, 인증 이름들, IP 제한인가, [우선순위, 규칙 길이], 앞부분을 떼는 것)]"""
        for rel, line, name, r, target in self.routers:
            eps = [e.strip().lower() for e in map(str, _l(r.get("entrypoints"))) if e.strip()]
            ms = [m for e in (eps or list(self.entry)) for m in self.entry.get(e, [])] + _l(r.get("middlewares"))
            auth, ip, strip = [], False, ""
            for m in dict.fromkeys(str(x).strip() for x in ms):
                d = self.mids.get(m.partition("@")[0].lower(), {})
                a, i = kind(d, self.mids)
                auth += [m] if m and (a or not d and any(w in m.lower() for w in ("auth", "oidc", "sso", "login"))) else []
                ip |= i
                sp = _lower(d).get("stripprefix")
                strip = strip or str((_l(_d(sp).get("prefixes")) or [""])[0]).split(",")[0]
            rule = str(r.get("rule") or "")
            try:
                pr = int(r.get("priority") or 0)
            except (TypeError, ValueError):
                pr = 0
            for p, how in paths(rule):
                yield rel, line, name, p, how, target, auth, ip, [-(pr or len(rule)), 0], strip, rule
