"""코드만으로는 안 보이는 연결을 만든다 (모두 근거 포함).

  - 저장 프로시저: 코드의 CALL/EXEC/withProcedureName → 프로시저 정의, 프로시저 내부 동적 SQL sink
  - MyBatis 어노테이션(@Select "${}") / @SelectProvider
  - XML 진입점: web.xml 서블릿, Struts 액션, Spring XML URL 매핑
  - 이벤트/메시지: Kafka, RabbitMQ, JMS, Spring Event, Guava EventBus, Celery, Node EventEmitter, kafkajs, amqplib
"""
from __future__ import annotations

import re
from collections import defaultdict

from .configs import _norm_proc
from .modules import services
from .struts import Struts

PROC_CALL_LIT = [
    re.compile(r"(?i)\{\s*(?:\?\s*=\s*)?call\s+([\w.\[\]\"`]+)"),
    re.compile(r"(?i)^\s*(?:call|exec(?:ute)?)\s+(?!immediate\b)([\w.\[\]\"`]+)"),
    re.compile(r"(?i)\bBEGIN\s+([\w.]+)\s*\("),
    re.compile(r"(?i)\bSELECT\s+(?:\*\s+FROM\s+)?([\w.]+)\s*\("),          # PG/Oracle 함수: SELECT * FROM fn_x(?)
]
PROC_CALL_FUNCS = {"withProcedureName", "withFunctionName", "callproc", "callfunc", "callProcedure",
                   "execProc", "executeProcedure", "procedure", "createStoredProcedureQuery",
                   "createNamedStoredProcedureQuery", "StoredProcedureQuery"}


def _strip(s: str) -> str:
    return s.strip().strip("\"'`")


def _min(a: str, b: str) -> str:
    rank = {"high": 3, "medium": 2, "low": 1, "": 0}
    return a if rank.get(a, 0) <= rank.get(b, 0) else b


# ============================================================ 저장 프로시저

def add_procedures(g) -> None:
    g.proc_index = defaultdict(list)
    n_dyn = 0
    for repo, xc in g.xconf.items():
        for p in xc.get("procedures", []):
            pid = f"{repo}::{p['file']}::PROC.{p['name']}@{p['line']}"
            g.funcs[pid] = {"id": pid, "repo": repo, "file": p["file"], "lang": "sql", "name": p["name"],
                            "cls": p["kind"], "line": p["line"], "end_line": p["end_line"], "params": p["params"],
                            "kind": "procedure", "annotations": [], "param_types": {},
                            "param_annos": [[] for _ in p["params"]], "assigns": {}, "local_types": {},
                            "has_body": True}
            g.proc_index[p["norm"]].append(pid)
            for d in p["dyn"]:
                idx = [i for i, x in enumerate(p["params"]) if x in d["params"]]
                g.sinks.append({"fid": pid, "rule": "sql-dynamic", "cat": "SQLI",
                                "sev": "critical" if idx else "medium", "file": p["file"], "line": d["line"],
                                "code": d["code"], "repo": repo, "args": [], "taint_params": idx,
                                "detail": f"프로시저 내부 동적 SQL ({d['kind']})" +
                                          (f" ← 파라미터 {', '.join(d['params'])}" if idx else
                                           " (파라미터 직접 흐름 미확인, 모든 파라미터 기준으로 추적)")})
                n_dyn += 1
            g._proc_raw = getattr(g, "_proc_raw", []) + [(pid, p)]
    if g.proc_index:
        print(f"[graph] 저장 프로시저/함수 {sum(map(len, g.proc_index.values()))}개, 내부 동적 SQL {n_dyn}개")


def _proc_targets(g, name: str, repo: str) -> tuple[list[str], str]:
    cands = g.proc_index.get(_norm_proc(name), [])
    same = [c for c in cands if g.funcs[c]["repo"] == repo]
    if same:
        return same[:3], "high"
    if len(cands) == 1:
        return cands, "high"
    return cands[:3], "medium" if cands else ""


def link_procedures(g) -> None:
    if not g.proc_index:
        return
    n = 0
    for idx, c in enumerate(g.calls):
        caller = g.funcs.get(c["caller"])
        if caller is None or not c["args"]:
            continue
        names = []
        if c["name"] in PROC_CALL_FUNCS and c["args"][0]["literal"]:
            names.append(_strip(c["args"][0]["text"]))
        for a in c["args"]:
            t0 = a.get("text", "")
            # 조립된 호출문: "EXEC sp_x '" + name + "'" / "CALL sp_x(" + id + ")"
            m0 = re.match(r"""^\s*[`'"]\s*(?:\{\s*)?(?:call|exec(?:ute)?)\s+([\w.\[\]]+)""", t0, re.I)
            if m0 and not a["literal"]:
                names.append(m0.group(1))
                continue
            if a["literal"] or "{}" in t0:
                t = _strip(a["text"])
                for rx in PROC_CALL_LIT:
                    m = rx.search(t)
                    if m:
                        names.append(m.group(1))
                        break
        has_var = any(not a["literal"] for a in c["args"])
        for nm in names:
            tgts, conf = _proc_targets(g, nm, caller["repo"])
            for t in tgts:
                if has_var:   # jdbcTemplate.update("{call X(?)}", a) → 인자 a 가 프로시저로
                    g._add_edge(c["caller"], t, "call", call_idx=idx, file=caller["file"], line=c["line"],
                                code=c["code"], confidence=conf, reason=f"프로시저 호출 '{nm}' → {g.funcs[t]['file']}",
                                repo=caller["repo"], args_all=True)
                else:         # withProcedureName("X") 후 .execute(값) → 호출 함수의 파라미터 전체 기준
                    g._add_edge(c["caller"], t, "call", file=caller["file"], line=c["line"], code=c["code"],
                                confidence=_min(conf, "medium"),
                                reason=f"프로시저 '{nm}' 호출 (실행 인자는 이후 체인에서 전달, 함수 파라미터 전체 기준)",
                                repo=caller["repo"], all_params=True)
                n += 1
    for fid, fn in g.funcs.items():
        for a in fn.get("annotations") or []:
            if a.get("name") in ("Procedure", "NamedStoredProcedureQuery"):
                nm = a["kv"].get("procedureName") or a["kv"].get("name") or a["kv"].get("value") or (a["args"][0] if a["args"] else "")
                for t in _proc_targets(g, _strip(str(nm)), fn["repo"])[0] if nm else []:
                    g._add_edge(fid, t, "call", file=fn["file"], line=a["line"], code=f"@{a['name']}({nm})", confidence="high",
                                reason=f"@{a['name']} → 프로시저 {nm}", repo=fn["repo"], all_params=True)
                    n += 1
    for pid, p in getattr(g, "_proc_raw", []):
        for cl in p["calls"]:
            for t in _proc_targets(g, cl["name"], g.funcs[pid]["repo"])[0]:
                if t != pid:
                    g._add_edge(pid, t, "call", file=p["file"], line=cl["line"], code=cl["code"], confidence="high",
                                reason=f"프로시저 내부 호출 {cl['name']}", repo=g.funcs[pid]["repo"], all_params=True)
                    n += 1
    for st in g.mybatis:
        sid = st.get("_sid")
        for nm in st.get("procs", []):
            for t in _proc_targets(g, nm, st["repo"])[0]:
                g._add_edge(sid, t, "call", file=st["file"], line=st["line"], code=f"{{call {nm}}}",
                            confidence="high", reason=f"MyBatis CALLABLE '{nm}'", repo=st["repo"], all_params=True)
                n += 1
    print(f"[graph] 프로시저 호출 연결 {n}개")


# ============================================================ MyBatis 어노테이션

def _provider_builds(g, t: str) -> bool:
    pf = g.funcs[t]
    pnames = set(pf["params"])
    return any(set(v["idents"]) & pnames for vs in pf["assigns"].values() for v in vs) or any(
        any(set(x["idents"]) & pnames for x in c["args"]) for c in g._calls_by_caller.get(t, []))


def _provider_bodies(g, t: str) -> list[str]:
    """SQL 을 실제로 만드는 함수들. Provider 메서드가 `return getProvider().같은일(인자)` 한 줄로 넘기기만 하면 넘겨받는 쪽을 본다
    (데이터베이스 종류별 구현 고르기). 넘겨받는 함수를 저장소에서 찾지 못하면 원래 메서드를 그대로 본다."""
    pf = g.funcs[t]
    rets = pf["assigns"].get("<return>", [])
    if len(rets) != 1 or len(pf["assigns"]) != 1:
        return [t]
    text = " ".join((rets[0].get("text") or "").split())
    if not text.endswith(")") or "+" in text or '"' in text:
        return [t]
    # 마지막 호출의 여는 괄호 → 그 앞의 이름과 인자
    depth, i = 0, len(text) - 1
    while i >= 0:
        depth += (text[i] == ")") - (text[i] == "(")
        if depth == 0:
            break
        i -= 1
    j = i
    while j > 0 and (text[j - 1].isalnum() or text[j - 1] in "_$"):
        j -= 1
    name, args = text[j:i], [x.strip() for x in text[i + 1:-1].split(",") if x.strip()]
    if not name or not all(x in pf["params"] for x in args):
        return [t]
    to = [u for u in g.by_name.get((pf["repo"], name), []) if u != t and len(g.funcs[u]["params"]) == len(args)
          and g.funcs[u]["cls"] != pf["cls"]]
    return to if 0 < len(to) <= 12 else [t]


def mybatis_annotations(g) -> None:
    n = 0
    seen: set = set()
    for fid, fn in list(g.funcs.items()):
        if fn["lang"] != "java" or not fn["annotations"]:
            continue
        for a in fn["annotations"]:
            if a["name"] in ("Select", "Insert", "Update", "Delete", "SelectKey"):
                body = " ".join(map(str, a["args"])) + " " + " ".join(map(str, a["kv"].values()))
                for m in re.finditer(r"\$\{([^}]+)\}", body):
                    g.sinks.append({"fid": fid, "rule": "mybatis-anno-dollar", "cat": "SQLI", "sev": "critical",
                                    "file": fn["file"], "line": a["line"], "code": f"@{a['name']}(... ${{{m.group(1)}}} ...)",
                                    "repo": fn["repo"], "args": [], "taint_params": [],
                                    "detail": f"MyBatis @{a['name']} 의 '${{{m.group(1)}}}' 치환 (바인딩 아님)"})
                    n += 1
                    break
                pm = re.search(r"(?i)\{\s*call\s+([\w.]+)", body)
                if pm and getattr(g, "proc_index", None):
                    for t in _proc_targets(g, pm.group(1), fn["repo"])[0]:
                        g._add_edge(fid, t, "call", file=fn["file"], line=a["line"], code=f"@{a['name']}({{call {pm.group(1)}}})",
                                    confidence="high", reason="MyBatis 어노테이션 프로시저 호출", repo=fn["repo"],
                                    all_params=True)
            elif a["name"].endswith("Provider") and a["name"][:-8] in ("Select", "Insert", "Update", "Delete"):
                ptype = str(a["kv"].get("type") or a["kv"].get("value") or "").replace(".class", "").split(".")[-1]
                pmeth = str(a["kv"].get("method") or fn["name"])
                for t in g.methods.get((fn["repo"], ptype, pmeth)) or g.methods_any_repo.get((ptype, pmeth), []):
                    g._add_edge(fid, t, "call", file=fn["file"], line=a["line"], code=f"@{a['name']}(type={ptype}, method={pmeth})",
                                confidence="high", reason="MyBatis SQL Provider", repo=fn["repo"], all_params=True)
                    for u in _provider_bodies(g, t):
                        if u in seen or not _provider_builds(g, u):
                            continue
                        seen.add(u)
                        pf = g.funcs[u]
                        g.sinks.append({"fid": u, "rule": "mybatis-provider", "cat": "SQLI", "sev": "high",
                                        "file": pf["file"], "line": pf["line"], "code": f"{pf['cls']}.{pf['name']}(...)",
                                        "repo": pf["repo"], "args": [], "taint_params": [],
                                        "detail": "MyBatis Provider 에서 파라미터로 SQL 문자열 조립 (바인딩 #{} 사용 여부 확인)"})
                        n += 1
    if n:
        print(f"[graph] MyBatis 어노테이션/Provider sink {n}개")


# ============================================================ XML 진입점

def xml_entries(g) -> None:
    n = 0
    g.struts = Struts(g, services(g))
    for repo, xc in g.xconf.items():
        for s in xc.get("servlets", []):
            for m in ("doGet", "doPost", "doPut", "doDelete", "service"):
                for fid in g.methods.get((repo, s["cls"], m), []) or g.methods_any_repo.get((s["cls"], m), []):
                    for path in s["paths"] or ["/"]:
                        g._add_entry(fid, m[2:].upper() if m != "service" else "ANY", path, "servlet(web.xml)", s["file"], s["line"], f"<servlet-mapping> {s['name']} → {', '.join(s['paths'])}")
                    n += 1
        for a in xc.get("struts", []):
            if a["framework"] == "struts2":
                for path, fid in g.struts.targets(repo, a):
                    path += "." + ((xc.get("struts_ext") or [""])[0] or "action")
                    g._add_entry(fid, "ANY", path, "struts2", a["file"], a["line"], f"<action> {path} → {a['cls'].split('.')[-1]}.{g.funcs[fid]['name']}")
                    g.struts.of.setdefault(fid, []).append((path, a))
                    n += 1
                continue
            fids = g.methods.get((repo, a["cls"], a["method"]), []) or g.methods_any_repo.get((a["cls"], a["method"]), [])
            if a.get("dispatch"):
                fids = [f for f in (g.methods_by_cls.get((repo, a["cls"]), [])) if "ActionMapping" in
                        g.funcs[f]["param_types"].values()] or fids
            for fid in fids:
                path = a["path"] + (f"?{a['dispatch']}={g.funcs[fid]['name']}" if a.get("dispatch") else "")
                g._add_entry(fid, "ANY", path, a["framework"], a["file"], a["line"], f"<action> {a['path']} → {a['cls']}")
                n += 1
        beans = xc.get("beans", {})
        for u in xc.get("xml_urls", []):
            cls = u.get("cls") or beans.get(u.get("bean", ""), "")
            if not cls:
                continue
            fids = []
            for m in ("handleRequest", "handleRequestInternal"):
                fids += g.methods.get((repo, cls, m), [])
            if not fids:
                fids = [f for f in g.methods_by_cls.get((repo, cls), [])
                        if "HttpServletRequest" in g.funcs[f]["param_types"].values()]
            for fid in fids:
                g._add_entry(fid, "ANY", u["path"], "spring-xml", u["file"], u["line"], f"Spring XML URL 매핑 {u['path']} → {cls}")
                n += 1
    if n:
        print(f"[graph] XML 설정 기반 진입점 {n}개")


# ============================================================ 시스템 묶음

def compute_systems(g) -> None:
    """레포 간 연결 근거(라우팅/HTTP/메시지/라이브러리 호출/프로시저/배포설정)로 연결된 레포끼리 시스템으로 묶는다.
    아무 연결이 없는 레포는 '독립' (별도 시스템, 임시, 폐기, 아직 못 찾은 연결 중 하나)."""
    repos = sorted(g.aliases)
    parent = {r: r for r in repos}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    links: dict[tuple, dict] = defaultdict(lambda: defaultdict(int))

    def union(a, b, kind):
        if a == b or a not in parent or b not in parent:
            return
        links[tuple(sorted((a, b)))][kind] += 1
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    for e in g.edges:
        s, d = g.funcs.get(e["src"]), g.funcs.get(e["dst"])
        if s and d and s["repo"] != d["repo"]:
            kind = e["type"] if e["type"] != "call" else ("procedure" if d["kind"] == "procedure" else "library")
            union(s["repo"], d["repo"], kind)
    for r in g.edge_routes:
        for t in g._route_target_repos(r):
            union(r["repo"], t, "route")
    for a, b in getattr(g, "_deploy_links", []):
        union(a, b, "deploy")
    for a, b in getattr(g, "_ai_links", []):     # 승인된 AI/수동 레포 연결 보정
        union(a, b, "보정")
    comps: dict[str, list[str]] = defaultdict(list)
    for r in repos:
        comps[find(r)].append(r)
    groups = sorted(comps.values(), key=lambda m: (-len(m), m[0]))
    by_repo, out, isolated = {}, [], []
    gw_roles = {"gateway", "proxy"}
    entry_repos = defaultdict(int)
    for e in g.entries.values():
        entry_repos[e["repo"]] += 1
    k = 0
    for members in groups:
        if len(members) == 1:
            r = members[0]
            role = g.inventory.get(r, {}).get("role", "")
            isolated.append({"repo": r, "role": role, "entries": entry_repos.get(r, 0),
                             "note": ("진입점 있음: 별도 시스템이거나, 연결(게이트웨이/호출 설정)을 못 찾음" if entry_repos.get(r)
                                      else "진입점 없음: 라이브러리/배치/설정/임시 레포 가능성")})
            by_repo[r] = "독립"
            continue
        k += 1
        gws = [r for r in members if g.inventory.get(r, {}).get("role") in gw_roles or
               any(x["repo"] == r and x["kind"] in ("spring-cloud-gateway", "zuul", "kong", "nginx") for x in g.edge_routes)]
        deg = defaultdict(int)
        kinds = defaultdict(int)
        for (a, b), kd in links.items():
            if a in members:
                deg[a] += sum(kd.values())
                deg[b] += sum(kd.values())
                for kk, v in kd.items():
                    kinds[kk] += v
        rep = (gws or sorted(members, key=lambda r: -deg[r]))[0]
        sid = f"S{k}"
        for r in members:
            by_repo[r] = sid
        out.append({"id": sid, "name": f"{sid} · {rep.split('/')[-1]}", "repos": members, "gateways": gws,
                    "size": len(members), "links": dict(kinds)})
    g.systems = {"by_repo": by_repo, "list": out, "isolated": isolated,
                 "links": [{"a": a, "b": b, **dict(kd)} for (a, b), kd in links.items()]}
    print(f"[graph] 시스템 묶음 {len(out)}개 (레포 {sum(s['size'] for s in out)}개), 독립 레포 {len(isolated)}개")


# ============================================================ Java 게이트웨이 DSL

_GW_PATH = re.compile(r"\.?\bpath\(\s*((?:\"[^\"]*\"\s*(?:,\s*)?)+)\)")      # \s*,?\s* 는 공백 분배로 지수 폭발
_GW_STRIP = re.compile(r"stripPrefix\(\s*(\d+)\s*\)")
_GW_REWRITE = re.compile(r"rewritePath\(\s*\"([^\"]*)\"\s*,\s*\"([^\"]*)\"\s*\)")
_GW_HOST = re.compile(r"\bhost\(\s*\"([^\"]*)\"")
_GW_METHOD = re.compile(r"\bmethod\(\s*(?:HttpMethod\.)?\"?(\w+)")
_GW_FILTER = re.compile(r"\.(filter|addRequestHeader|tokenRelay|circuitBreaker|requestRateLimiter|"
                        r"setPath|prefixPath|filters)\(([^()]*)")


def java_gateway_routes(g) -> None:
    """Spring Cloud Gateway 를 Java 코드로 정의한 라우트:
       builder.routes().route("id", r -> r.path("/api/x/**").filters(f -> f.stripPrefix(1)).uri("lb://svc"))"""
    from ..gateway import _route
    n = 0
    for c in g.calls:
        if c["name"] != "uri" or not c["args"] or not c["args"][0]["literal"]:
            continue
        fn = g.funcs.get(c["caller"])
        if fn is None or fn["lang"] not in ("java", "kotlin"):
            continue
        recv = c["recv"]
        if "path(" not in recv and "host(" not in recv:
            continue
        # recv 는 120자로 잘려 있을 수 있으므로 같은 함수의 path() 호출들에서 보완
        paths = [p for grp in _GW_PATH.findall(recv) for p in re.findall(r"\"([^\"]*)\"", grp)]
        if not paths:
            paths = [_strip(a["text"]) for x in g._calls_by_caller.get(fn["id"], [])
                     if x["name"] == "path" and x["line"] <= c["line"] for a in x["args"] if a["literal"]][-1:]
        filters = []
        m = _GW_STRIP.search(recv)
        if not m:
            for x in g._calls_by_caller.get(fn["id"], []):
                if x["name"] == "stripPrefix" and x["line"] <= c["line"] and x["args"]:
                    filters.append(f"StripPrefix={_strip(x['args'][0]['text'])}")
        else:
            filters.append(f"StripPrefix={m.group(1)}")
        m = _GW_REWRITE.search(recv)
        if m:
            filters.append(f"RewritePath={m.group(1)}, {m.group(2)}")
        for fm in _GW_FILTER.finditer(recv):
            if fm.group(1) not in ("filters",):
                filters.append(fm.group(1) + (f"({fm.group(2)[:40]})" if fm.group(2) else ""))
        target = _resolve_cfg(g, fn["repo"], _strip(c["args"][0]["text"]))
        for p in paths or [""]:
            r = _route(fn["repo"], fn["file"], "spring-cloud-gateway", p, target,
                       route_id="java-dsl", methods=",".join(_GW_METHOD.findall(recv)),
                       hosts=",".join(_GW_HOST.findall(recv)), filters=";".join(filters))
            r["line"] = c["line"]
            r["code"] = c["code"]
            g.edge_routes.append(r)
            n += 1
    if n:
        print(f"[graph] Java 코드로 정의된 게이트웨이 라우트 {n}개")


# ============================================================ 이벤트 / 메시지

def _lits(args) -> list[str]:
    return [_strip(a["text"]) for a in args if a["literal"] and a["text"][:1] in "\"'`"]


def _resolve_cfg(g, repo: str, s: str) -> str:
    cfg = g.configs.get(repo, {})
    return re.sub(r"\$\{([^}:]+)(?::([^}]*))?\}", lambda m: cfg.get(m.group(1), m.group(2) or m.group(0)), s)


def _event_type(g, caller: dict, arg: dict) -> str:
    m = re.search(r"\bnew\s+([\w.]+)\s*[(<]", arg["text"])
    if m:
        return m.group(1).split(".")[-1]
    for i in arg["idents"][:1]:
        t = caller["local_types"].get(i) or caller["param_types"].get(i)
        if not t and caller["cls"]:
            t = g._field_type(caller["repo"], caller["cls"], i.replace("this.", ""))
        if t:
            return t
    return ""


_TAKES = frozenset(("handle", "handleasync", "execute", "executeasync", "__invoke", "on"))
_SENDS = frozenset(("send", "sendasync", "publish", "publishasync", "dispatch", "dispatchasync", "dispatchsync", "execute", "executeasync", "query", "queryasync", "invoke", "invokeasync", "request", "sendandwait", "handle", "ask"))
_BUSES = ("mediator", "sender", "publisher", "bus", "gateway", "dispatcher", "mediatr")


def _takes_commands(g, fn: dict) -> bool:
    """명령 객체를 받는 처리기인가: IRequestHandler<RenamePermit, bool> 의 Handle · @CommandHandler(DropNote) 클래스의 execute · #[AsMessageHandler] 의 __invoke"""
    if fn["name"].lower() not in _TAKES or not fn.get("cls") or not fn.get("has_body", True):
        return False
    cs = g.resolver.own_class(fn)[:1]
    marks = [a["name"] for a in (*(fn.get("annotations") or ()), *(a for c in cs for a in c.get("annotations") or ()))]
    kinds = [b.split("<")[0].rpartition(".")[2] for c in cs for b in c.get("bases") or ()]
    return any(x.endswith("Handler") for x in (*marks, *kinds, fn["cls"]))


def link_commands(g) -> None:
    """명령 객체를 보내는 줄 → 그 형을 받는 처리기. 받는 쪽은 보내는 줄 어디에도 이름이 적히지 않는다:
    mediator.Send(new RenamePermit(id, title)) → class RenamePermitHandler : IRequestHandler<RenamePermit, bool> { Handle(RenamePermit command, …) }"""
    takes, n = defaultdict(list), 0
    for fid, fn in g.funcs.items():
        if fn["lang"] in ("csharp", "java", "kotlin", "typescript", "tsx", "php") and (kinds := fn.get("param_types")) and _takes_commands(g, fn):
            t = str(next(iter(kinds.values())) or "").split("<")[-1].strip("> ?").replace("\\", ".").rpartition(".")[2]
            if t[:1].isupper():
                takes[(fn["repo"], t)].append(fid)
    for idx, c in enumerate(g.calls) if takes else ():
        fn = g.funcs.get(c["caller"])
        if fn is None or not c["args"] or c["name"].rpartition(".")[2].lower() not in _SENDS:
            continue
        nm = (c["recv"] or "").replace("->", ".").rpartition(".")[2].lstrip("$")
        kind = str((fn.get("param_types") or {}).get(nm) or fn.get("cls") and g._field_type(fn["repo"], fn["cls"], nm) or "")          # this.commands: CommandBus
        if not any(w in x.lower() for w in _BUSES for x in (nm, kind)):
            continue
        for t in takes.get((fn["repo"], _command_type(g, fn, c["args"][0])), ())[:5]:
            if t != c["caller"]:
                g._add_edge(c["caller"], t, "call", call_idx=idx, file=fn["file"], line=c["line"], code=c["code"], confidence="high",
                            reason=f"{c['name']}() 로 보낸 명령을 {g.funcs[t]['cls']} 이(가) 받는다", repo=fn["repo"])
                n += 1
    if n:
        print(f"[graph] 명령 객체를 보내는 줄 → 받는 처리기 {n}개 연결")


def _command_type(g, fn: dict, arg: dict) -> str:
    """보내는 것의 형: new RenamePermit(id) · command with { Id = id } · 담아 둔 변수"""
    t = (arg.get("text") or "").strip()
    for _ in range(3):
        head = t.removeprefix("new ").lstrip()
        j = next((i for i, ch in enumerate(head) if not (ch.isalnum() or ch in "_.$\\")), len(head))
        nm = head[:j].replace("\\", ".").rpartition(".")[2]
        if t.startswith("new ") or head[j:j + 1] == "(" and nm[:1].isupper():
            return nm
        root = head[:j].partition(".")[0]
        kind = str((fn.get("local_types") or {}).get(root) or (fn.get("param_types") or {}).get(root) or "")
        if kind and kind != "var":
            return kind.split("<")[0].strip("?").replace("\\", ".").rpartition(".")[2]
        puts = (fn.get("assigns") or {}).get(root) or ()
        if len(puts) != 1 or not (t := (puts[0].get("text") or "").strip()):
            return ""
    return ""


_STREAM = frozenset(("data", "end", "error", "close", "finish", "aborted", "readable", "drain", "exit", "timeout"))
_STREAMS = frozenset(("req", "request", "res", "response", "stdout", "stderr", "stdin", "stream", "readStream", "writeStream", "proc", "process", "child", "childProcess", "subprocess", "upstream", "proxyReq", "proxyRes"))


def link_events(g) -> None:
    consumers: dict[str, list[tuple[str, str, int, str]]] = defaultdict(list)   # key -> (fid, file, line, code)
    # ---- 소비자
    for fid, fn in g.funcs.items():
        lang = fn["lang"]
        for a in fn["annotations"]:
            nm = a["name"]
            if lang in ("java", "kotlin") and nm in ("KafkaListener", "RabbitListener", "JmsListener", "SqsListener",
                                         "StreamListener", "KafkaHandler"):
                vals = []
                for k in ("topics", "queues", "destination", "value", "topicPattern", "target"):
                    v = a["kv"].get(k)
                    if v:
                        vals += v if isinstance(v, list) else [v]
                vals += [x for x in a["args"] if isinstance(x, str)]
                for v in vals:
                    t = _resolve_cfg(g, fn["repo"], str(v))
                    consumers[f"topic:{t}"].append((fid, fn["file"], a["line"], f"@{nm}({t})"))
            elif lang in ("java", "kotlin") and nm in ("EventListener", "TransactionalEventListener", "Subscribe", "EventHandler"):
                t = next(iter(fn["param_types"].values()), "")
                if t:
                    consumers[f"event:{fn['repo']}:{t}"].append((fid, fn["file"], a["line"], f"@{nm} ({t})"))
            elif lang == "python" and nm in ("task", "shared_task", "periodic_task"):
                key = a["kv"].get("name") or fn["name"]
                consumers[f"celery:{fn['repo']}:{key}"].append((fid, fn["file"], a["line"], f"@{a.get('recv', '')}.{nm}"))
        if fn["lang"] in ("java", "kotlin") and fn["name"] == "onApplicationEvent" and fn["param_types"]:
            t = next(iter(fn["param_types"].values()))
            consumers[f"event:{fn['repo']}:{t}"].append((fid, fn["file"], fn["line"], f"ApplicationListener<{t}>"))
    inline_at = defaultdict(list)
    for c in g.calls:
        if c["kind"] == "inline":
            inline_at[(c["caller"], c["line"])].append(c["target"])
    js_consumer_vars = defaultdict(list)
    for c in g.calls:
        fn = g.funcs.get(c["caller"])
        if fn is None or fn["lang"] not in ("javascript", "typescript", "tsx"):
            continue
        if c["name"] in ("on", "once", "addListener", "consume", "subscribe") and c["args"]:
            lits = _lits(c["args"][:1])
            if lits and lits[0] in _STREAM and c["name"] != "consume" and c["recv"].replace("?.", ".").rsplit(".", 1)[-1] in _STREAMS:
                continue                                     # req.on("end", …): 받은 요청이나 자식 프로세스의 글을 읽는 자리지 누가 보내는 사건이 아니다
            handlers = inline_at.get((c["caller"], c["line"]), [])
            if c["name"] == "subscribe":
                tl = re.findall(r"topics?\s*:\s*\[?\s*['\"]([^'\"]+)", c["args"][0]["text"])
                js_consumer_vars[(fn["repo"], fn["file"], c["recv"])] += tl
                continue
            if lits and handlers:
                key = f"topic:{lits[0]}" if c["name"] == "consume" else f"emit:{fn['repo']}:{lits[0]}"
                for h in handlers:
                    consumers[key].append((h, fn["file"], c["line"], c["code"]))
    for c in g.calls:
        fn = g.funcs.get(c["caller"])
        if fn is None or c["name"] != "run":
            continue
        topics = js_consumer_vars.get((fn["repo"], fn["file"], c["recv"]))
        if topics:
            hs = [f["id"] for f in g.funcs_in_file(fn["repo"], fn["file"])
                  if f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + 4]
            for t in topics:
                for h in hs:
                    consumers[f"topic:{t}"].append((h, fn["file"], c["line"], c["code"]))
    # 소비자는 메시지 진입점
    for key, lst in consumers.items():
        for fid, file, line, code in lst:
            if fid not in g.entries and fid in g.funcs:
                k = key.split(":")
                g._add_entry(fid, "MQ" if k[0] == "topic" else "EVENT", key if k[0] == "topic" else f"{k[0]}:{k[-1]}",
                             "message", file, line, code, "high", "메시지/이벤트 소비자 (생산자 쪽으로 계속 추적)")
    # ---- 생산자
    n = 0
    for idx, c in enumerate(g.calls):
        fn = g.funcs.get(c["caller"])
        if fn is None or not c["args"]:
            continue
        keys, lang, recv = [], fn["lang"], c["recv"]
        if lang in ("java", "kotlin"):
            if c["name"] in ("send", "sendDefault", "sendMessage") and re.search(r"(?i)kafka|producer|template", recv):
                keys = [f"topic:{_resolve_cfg(g, fn['repo'], t)}" for t in _lits(c["args"][:1])]
            elif c["name"] in ("convertAndSend", "send", "convertSendAndReceive") and re.search(r"(?i)rabbit|amqp|jms|template", recv):
                keys = [f"topic:{_resolve_cfg(g, fn['repo'], t)}" for t in _lits(c["args"][:-1])]
            elif c["name"] in ("publishEvent", "post", "postAsync", "multicastEvent"):
                t = _event_type(g, fn, c["args"][0])
                if t:
                    keys = [f"event:{fn['repo']}:{t}"]
        elif lang == "python":
            if c["name"] in ("delay", "apply_async", "s", "si") and recv:
                keys = [f"celery:{fn['repo']}:{recv.split('.')[-1]}"]
            elif c["name"] == "send_task":
                keys = [f"celery:{fn['repo']}:{t}" for t in _lits(c["args"][:1])]
            elif c["name"] in ("send", "produce", "publish", "basic_publish") and re.search(r"(?i)producer|channel|kafka", recv):
                keys = [f"topic:{t}" for t in _lits(c["args"])]
        elif lang in ("javascript", "typescript", "tsx"):
            if c["name"] == "emit":
                keys = [f"emit:{fn['repo']}:{t}" for t in _lits(c["args"][:1])]
            elif c["name"] in ("send", "sendBatch") and re.search(r"(?i)producer|kafka", recv):
                keys = [f"topic:{t}" for t in re.findall(r"topic\s*:\s*['\"]([^'\"]+)", c["args"][0]["text"])]
            elif c["name"] in ("sendToQueue", "publish") and re.search(r"(?i)channel|ch|amqp|rabbit", recv):
                keys = [f"topic:{t}" for t in _lits(c["args"][:2])]
        for key in keys:
            for cfid, cfile, cline, ccode in consumers.get(key, []):
                g._add_edge(c["caller"], cfid, "event", call_idx=idx, file=fn["file"], line=c["line"], code=c["code"],
                            confidence="high" if key.startswith(("event:", "celery:", "emit:")) else "medium",
                            reason=f"{key.split(':')[0]} '{key.split(':')[-1]}' 생산 → 소비 ({cfile}:{cline})",
                            repo=fn["repo"], args_all=True)
                n += 1
    nc = sum(len(v) for v in consumers.values())
    if nc or n:
        print(f"[graph] 메시지/이벤트 소비자 {nc}개, 생산→소비 연결 {n}개")
