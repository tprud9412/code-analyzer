"""Apache httpd 설정을 읽는다: 어느 주소를 어느 서버로 넘기고, 그 주소에 어떤 접근 제한이 걸리는가.

  - 넘기는 곳: ProxyPass · ProxyPassMatch(먼저 적은 것이 이긴다) · RewriteRule … [P] · JkMount(톰캣). balancer:// 와 workers.properties 의 서버 이름까지 푼다
  - 접근 제한: <Location> · <LocationMatch> 의 Require · AuthType · Allow/Deny. 겹치면 뒤에 적은 것이 이긴다
  - <Directory> · .htaccess 는 파일 폴더에 걸리는 것이라 뒤로 넘기는 주소에는 걸리지 않는다 → 여기서 세지 않는다
"""
from __future__ import annotations

from typing import NamedTuple

SECTIONS = ("virtualhost", "location", "locationmatch", "proxy", "proxymatch", "directory", "directorymatch", "files", "filesmatch", "limit", "limitexcept", "if", "requireany", "requireall", "requirenone")
_IP = ("ip", "host", "local", "forward-dns")


class Node(NamedTuple):
    name: str                                                # 소문자
    args: list
    kids: list | None                                        # <…> 묶음이 아니면 None
    line: int


def _split(text: str) -> list:
    """띄어쓰기로 나누되 따옴표 안은 한 덩이로"""
    out, cur, q = [], "", ""
    for c in text:
        if q:
            if c == q:
                q = ""
            else:
                cur += c
        elif c in "\"'" and not cur:
            q = c
        elif c.isspace():
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += c
    return out + ([cur] if cur else [])


def looks(text: str) -> bool:
    """httpd 설정으로 보이는가"""
    low = text.lower()
    return any(w in low for w in ("proxypass ", "proxypassmatch ", "jkmount ")) or "<virtualhost" in low and "rewriterule" in low


def parse(text: str) -> list:
    root: list = []
    stack, buf, at = [root], "", 0
    for n, raw in enumerate(text.split("\n"), 1):
        l = raw.strip()
        if not buf:
            at = n
        if l.endswith("\\"):                                  # 다음 줄로 이어진다
            buf += l[:-1] + " "
            continue
        l, buf = buf + l, ""
        if not l or l[0] == "#":
            continue
        if l.startswith("</"):
            name = l[2:].split(">")[0].strip().lower()
            if name in SECTIONS and len(stack) > 1:
                stack.pop()
            continue
        if l[0] == "<":
            ws = _split(l[1:].rsplit(">", 1)[0])
            name = ws[0].lower() if ws else ""
            if name in SECTIONS:                             # <IfModule> · <IfDefine> 은 없는 것으로 보고 안의 것을 그대로 쓴다
                kids: list = []
                stack[-1].append(Node(name, ws[1:], kids, at))
                stack.append(kids)
            continue
        ws = _split(l)
        stack[-1].append(Node(ws[0].lower(), ws[1:], None, at))
    return root


class Rule(NamedTuple):
    """<Location> 하나"""
    path: str
    rx: bool
    auth: list
    any_ok: bool
    ip: bool
    open: bool                                               # Require all granted
    headers: dict
    line: int


def _access(nodes: list, up: dict | None = None, inany: bool = False) -> dict:
    """이 묶음에 적힌 접근 제한"""
    st = up or {"type": "", "auth": [], "ip": False, "open": False, "any": False, "said": False, "hdr": {}}
    for x in nodes:
        a = [w.lower() for w in x.args]
        if x.kids is not None:
            if x.name in ("requireany", "requireall"):
                _access(x.kids, st, x.name == "requireany")
        elif x.name == "authtype" and a and a[0] != "none":
            st["type"] = x.args[0]
        elif x.name == "satisfy" and a:
            st["any"] = a[0] == "any"
        elif x.name == "require" and a:
            st["said"] = True
            if a[0] in _IP:
                st["ip"] = True
                st["any"] |= inany or not st["auth"]          # Require 를 나란히 적으면 하나만 맞아도 통과한다
            elif a[:2] == ["all", "granted"]:
                st["open"] = True
            elif a[0] not in ("all", "not", "method", "env"):
                st["auth"].append(" ".join(x.args[:2]))
        elif x.name in ("deny", "allow") and a[:1] == ["from"]:
            st["said"] = True
            if x.name == "deny" and "all" in a:
                st["ip"] = True
            elif x.name == "allow" and "all" in a:
                st["open"] = True
        elif x.name == "requestheader" and len(a) > 1 and a[0] in ("set", "unset"):
            st["hdr"][a[1]] = " ".join(x.args[2:])
    return st


def _rule(x: Node) -> Rule | None:
    if not x.args:
        return None
    rx = x.name == "locationmatch" or x.args[0] == "~" and len(x.args) > 1
    st = _access(x.kids or [])
    auth = [f"{st['type'] or 'AuthType'}: Require {r}" for r in st["auth"]]
    ip = st["ip"] and not st["open"]
    if not (st["said"] or st["hdr"]):
        return None
    return Rule(x.args[-1] if rx else x.args[0], rx, auth, bool(auth) and ip and st["any"], ip, st["open"] or not auth and not ip, st["hdr"], x.line)


def workers(text: str) -> dict:
    """workers.properties → 일꾼 이름 → 서버들"""
    host, inside = {}, {}
    for l in text.split("\n"):
        k, _, v = l.strip().partition("=")
        ws = k.strip().split(".")
        if len(ws) == 3 and ws[0] == "worker":
            if ws[2] == "host":
                host[ws[1]] = v.strip()
            elif ws[2] in ("balance_workers", "balanced_workers"):
                inside[ws[1]] = [w.strip() for w in v.split(",")]
    return {**{k: [v] for k, v in host.items()}, **{k: [host[w] for w in ws if w in host] for k, ws in inside.items()}}


def _under(p: str, top: str) -> bool:
    t = top.rstrip("/")
    return p == t or p.startswith(t + "/") or not t


def server_routes(nodes: list, up: list, jk: dict) -> list:
    """가상 호스트 하나(또는 맨 바깥) → [(주소, 정규식인가, 대상, 앞부분, 제한, 서버 이름들, 줄, 차례)]. up: 맨 바깥에 적힌 <Location> 들"""
    rules = up + [r for x in nodes if x.name in ("location", "locationmatch") for r in [_rule(x)] if r]
    pools = {" ".join(x.args).split("://", 1)[1].rstrip("/"): [y.args[0].split("://")[-1].split("/")[0] for y in x.kids or [] if y.name == "balancermember" and y.args]
             for x in nodes if x.name == "proxy" and x.args and x.args[0].startswith("balancer://")}
    hdr = {}
    for x in nodes:
        if x.name == "requestheader" and len(x.args) > 1 and x.args[0].lower() in ("set", "unset"):
            hdr[x.args[1].lower()] = " ".join(x.args[2:])
    got = []                                                 # (주소, 정규식, 대상, 서버들, 줄)

    def take(x, base=""):
        a = x.args
        if x.name in ("proxypass", "proxypassmatch"):
            p, to = (base, a[0]) if base and len(a) >= 1 and ("://" in a[0] or a[0] == "!") else (a[0], a[1]) if len(a) > 1 else ("", "")
            if to:
                name = to.split("://", 1)[-1].split("/")[0]
                got.append((p, x.name == "proxypassmatch", to, pools.get(name, []) if to.startswith("balancer://") else [], x.line))
        elif x.name == "jkmount" and len(a) > 1:
            p = a[0].split("|")[0]
            got.append((p.rstrip("*") or "/", False, "ajp://" + a[1], jk.get(a[1], []), x.line))
        elif x.name == "rewriterule" and len(a) > 2 and "P" in a[2].strip("[]").split(",") and "://" in a[1]:
            got.append((a[0] if a[0].startswith("^") else "^" + a[0], True, a[1].split("$")[0], [], x.line))
    for x in nodes:
        if x.kids is None:
            take(x)
        elif x.name == "location" and x.args:
            for y in x.kids:
                take(y, x.args[0])
    got.sort(key=lambda g: g[2].startswith("ajp://"))          # 앞의 것이 이긴다. JkMount 는 ProxyPass 다음
    out = []
    for n, (p, rx, to, hosts, line) in enumerate(got):
        def state(q):
            """이 주소에 겹쳐 걸리는 <Location> 가운데 접근 제한은 뒤에 적은 것"""
            st = {"auth": [], "ip": False, "any": False, "hdr": dict(hdr), "line": 0}
            for r in rules:
                if not r.rx and _under(q, r.path) or r.rx and r.path == q:
                    st["hdr"].update(r.headers)
                    if r.auth or r.ip or r.open:
                        st.update(auth=r.auth, ip=r.ip, any=r.any_ok, line=r.line)
            return st
        drop = to == "!"
        pts = [] if rx or drop else sorted({r.path.rstrip("/") or "/" for r in rules if not r.rx and _under(r.path, p) and r.path.rstrip("/") != p.rstrip("/")}, key=lambda x: (-len(x), x))
        rest = [] if drop else [r.path for r in rules if r.rx]
        base = "" if rx else to.split("://", 1)[-1].partition("/")[1] + to.split("://", 1)[-1].partition("/")[2]
        for m, (q, isrx) in enumerate([(q, True) for q in rest] + [(q, False) for q in pts] + [(p, rx)]):
            out.append({"path": q, "rx": isrx, "target": to, "hosts": hosts, "state": state(q), "line": line, "order": [n, m], "under": "/" if rx else p, "drop": drop,
                        "base": None if to.startswith("ajp://") or isrx else (base.rstrip("/") + "/" + (q[len(p.rstrip("/")):] if q != p else "").lstrip("/")).rstrip("/") or "/"})
    return out


def servers(text: str, jk: dict) -> list:
    """설정 파일 하나 → [(가상 호스트의 줄, 이름, 듣는 포트, 라우트들)]"""
    top = parse(text)
    shared = [r for x in top if x.name in ("location", "locationmatch") for r in [_rule(x)] if r]
    out = []
    hosts = [x for x in top if x.name == "virtualhost"]
    for v in hosts:
        names = [a for y in v.kids if y.name in ("servername", "serveralias") for a in y.args]
        out.append((v.line, ",".join(names), " ".join(v.args), server_routes(v.kids, shared, jk)))
    out.append((0, "", "", server_routes(top, [], jk)))
    return out
