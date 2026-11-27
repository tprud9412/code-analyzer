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

PROC_CALL_LIT = [
    re.compile(r"(?i)\{\s*(?:\?\s*=\s*)?call\s+([\w.\[\]\"`]+)"),
    re.compile(r"(?i)^\s*(?:call|exec(?:ute)?)\s+(?!immediate\b)([\w.\[\]\"`]+)"),
    re.compile(r"(?i)\bBEGIN\s+([\w.]+)\s*\("),
]
PROC_CALL_FUNCS = {"withProcedureName", "withFunctionName", "callproc", "callfunc", "callProcedure",
                   "execProc", "executeProcedure", "procedure"}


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
            if a["literal"] or "{}" in a.get("text", ""):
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

def mybatis_annotations(g) -> None:
    n = 0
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
                for t in g.methods_any_repo.get((ptype, pmeth), []):
                    g._add_edge(fid, t, "call", file=fn["file"], line=a["line"], code=f"@{a['name']}(type={ptype}, method={pmeth})",
                                confidence="high", reason="MyBatis SQL Provider", repo=fn["repo"], all_params=True)
                    pf = g.funcs[t]
                    pnames = set(pf["params"])
                    builds = any(set(v["idents"]) & pnames for vs in pf["assigns"].values() for v in vs) or any(
                        any(set(x["idents"]) & pnames for x in c["args"]) for c in g._calls_by_caller.get(t, []))
                    if builds:
                        g.sinks.append({"fid": t, "rule": "mybatis-provider", "cat": "SQLI", "sev": "high",
                                        "file": pf["file"], "line": pf["line"], "code": f"{pf['cls']}.{pf['name']}(...)",
                                        "repo": pf["repo"], "args": [], "taint_params": [],
                                        "detail": "MyBatis Provider 에서 파라미터로 SQL 문자열 조립 (바인딩 #{} 사용 여부 확인)"})
                        n += 1
    if n:
        print(f"[graph] MyBatis 어노테이션/Provider sink {n}개")


# ============================================================ XML 진입점

def xml_entries(g) -> None:
    n = 0
    for repo, xc in g.xconf.items():
        for s in xc.get("servlets", []):
            for m in ("doGet", "doPost", "doPut", "doDelete", "service"):
                for fid in g.methods.get((repo, s["cls"], m), []) or g.methods_any_repo.get((s["cls"], m), []):
                    g._add_entry(fid, m[2:].upper() if m != "service" else "ANY", s["paths"][0] if s["paths"] else "/",
                                 "servlet(web.xml)", s["file"], s["line"], f"<servlet-mapping> {s['name']} → {', '.join(s['paths'])}",
                                 "high", ("추가 경로: " + ", ".join(s["paths"][1:])) if len(s["paths"]) > 1 else "")
                    n += 1
        for a in xc.get("struts", []):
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


def link_events(g) -> None:
    consumers: dict[str, list[tuple[str, str, int, str]]] = defaultdict(list)   # key -> (fid, file, line, code)
    # ---- 소비자
    for fid, fn in g.funcs.items():
        lang = fn["lang"]
        for a in fn["annotations"]:
            nm = a["name"]
            if lang == "java" and nm in ("KafkaListener", "RabbitListener", "JmsListener", "SqsListener",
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
            elif lang == "java" and nm in ("EventListener", "TransactionalEventListener", "Subscribe", "EventHandler"):
                t = next(iter(fn["param_types"].values()), "")
                if t:
                    consumers[f"event:{fn['repo']}:{t}"].append((fid, fn["file"], a["line"], f"@{nm} ({t})"))
            elif lang == "python" and nm in ("task", "shared_task", "periodic_task"):
                key = a["kv"].get("name") or fn["name"]
                consumers[f"celery:{fn['repo']}:{key}"].append((fid, fn["file"], a["line"], f"@{a.get('recv', '')}.{nm}"))
        if fn["lang"] == "java" and fn["name"] == "onApplicationEvent" and fn["param_types"]:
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
            hs = [f["id"] for f in g.funcs.values() if f["file"] == fn["file"] and f["repo"] == fn["repo"]
                  and f["kind"] == "anon" and c["line"] <= f["line"] <= c["line"] + 4]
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
        if lang == "java":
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
