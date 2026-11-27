"""sink 에서 시작해 외부 진입점까지 거꾸로 추적한다.

각 단계에서 '어떤 값이 어떤 파라미터로 흘러왔는지'를 계산해서
  - 호출부가 상수만 넘기면 그 경로는 제외 (pruned)
  - sanitizer(숫자 변환, escape, basename 등)를 거친 값은 그 카테고리에 대해 제외 → SANITIZED 로 근거와 함께 보고
  - 외부입력 패턴(request.getParameter, $_GET, req.body...)을 만나면 source 확인
  - 진입점(라우트 핸들러)에 닿으면 외부 노출 여부(게이트웨이/Ingress)와 인증 여부를 붙인다
  - 진입점이 내부 전용이면 그 엔드포인트를 HTTP/메시지로 부르는 다른 서비스로 계속 거슬러 올라간다
"""
from __future__ import annotations

import re
from collections import defaultdict, deque

from . import sinks as S
from .graph import Graph

CONF_RANK = {"high": 3, "medium": 2, "low": 1}
VERDICT_RANK = {"EXTERNAL": 7, "FRONTEND_CALLED": 6, "DIRECT_FILE": 5, "INTERNAL_ENTRY": 4, "NOT_ROUTED": 4,
                "NO_CALLER": 2, "SANITIZED": 1, "LIMIT": 0}
VERDICT_WEIGHT = {"EXTERNAL": 3.0, "FRONTEND_CALLED": 2.6, "DIRECT_FILE": 2.4, "INTERNAL_ENTRY": 1.5,
                  "NOT_ROUTED": 1.4, "NO_CALLER": 0.8, "SANITIZED": 0.3, "LIMIT": 0.8}
VERDICT_LABEL = {
    "EXTERNAL": "외부 노출 경로로 도달",
    "FRONTEND_CALLED": "프론트엔드가 호출 (게이트웨이 경유 추정)",
    "DIRECT_FILE": "PHP 파일 직접 접근",
    "INTERNAL_ENTRY": "내부 전용 진입점까지 도달",
    "NOT_ROUTED": "서비스는 라우팅되나 이 경로는 미포함",
    "NO_CALLER": "호출자 없음 (끊긴 체인)",
    "SANITIZED": "모든 경로가 sanitizer 를 거침",
    "LIMIT": "탐색 한도 도달",
}
AUTH_WEIGHT = {"REQUIRED": 0.55, "LIKELY": 0.75, "UNKNOWN": 1.0, "PUBLIC": 1.15}
AUTH_LABEL = {"REQUIRED": "인증 필요", "LIKELY": "인증 추정", "UNKNOWN": "인증 미확인", "PUBLIC": "인증 없음(공개)"}
MAX_DEPTH = 25
MAX_STATES = 3000
MAX_TERMINALS = 40


def _min_conf(a: str, b: str) -> str:
    return a if CONF_RANK.get(a, 0) <= CONF_RANK.get(b, 0) else b


def _param_index(fn: dict, name: str) -> int | None:
    for i, p in enumerate(fn["params"]):
        if p == name or (p[:1] in "{[" and re.search(rf"\b{re.escape(name)}\b", p)):
            return i
    return None


def _empty():
    return {"params": set(), "sources": set(), "fields": set(), "unknown": set(), "via": [], "sanitized": []}


def _has(cl) -> bool:
    return bool(cl["params"] or cl["sources"] or cl["fields"] or cl["unknown"])


def closure(fn: dict, idents: list[str], sources: list[str], cat: str = "") -> dict:
    """함수 안에서 식별자들이 어디서 왔는지 (파라미터/외부입력/필드/미확인) 대입식을 따라 계산.
    sanitizer 를 거친 대입은 따라가지 않고 sanitized 에 근거를 남긴다."""
    res = _empty()
    res["sources"].update(sources)
    seen, work = set(), list(idents)
    while work:
        v = work.pop()
        if v in seen or len(seen) > 300:
            continue
        seen.add(v)
        base = v.split(".")[0].split("[")[0] if not v.startswith("this.") else v
        asg = fn["assigns"].get(v) or fn["assigns"].get(base)
        if asg:
            for a in asg:
                ids, srcs, san = S.effective(a, fn["lang"], cat)
                if san:
                    res["sanitized"].append({"var": v, "line": a["line"], "text": a["text"],
                                             "names": [s["name"] for s in san]})
                res["via"].append({"var": v, "line": a["line"], "text": a["text"]})
                res["sources"].update(srcs)
                work.extend(ids)
            pi = _param_index(fn, base)
            if pi is not None:
                res["params"].add(pi)
            continue
        pi = _param_index(fn, base)
        if pi is not None:
            res["params"].add(pi)
        elif v.startswith("this."):
            res["fields"].add(v)
        elif not (base[:1].isupper()):
            res["unknown"].add(v)
    return res


def _flow_text(fn: dict, cl: dict) -> str:
    parts = []
    if cl["sources"]:
        parts.append("외부입력 " + ", ".join(sorted(cl["sources"]))[:120])
    if cl["params"]:
        parts.append("파라미터 " + ", ".join(f"{fn['params'][i]}(#{i})" for i in sorted(cl["params"])
                                           if i < len(fn["params"])))
    if cl["fields"]:
        parts.append("필드 " + ", ".join(sorted(cl["fields"]))[:80])
    if cl["unknown"] and not (cl["params"] or cl["sources"]):
        parts.append("출처 미확인 " + ", ".join(sorted(cl["unknown"]))[:80])
    if cl["via"]:
        parts.append("경유: " + " ← ".join(f"{v['var']}(L{v['line']})" for v in cl["via"][:4]))
    if cl.get("sanitized"):
        parts.append("sanitizer: " + ", ".join(f"{'/'.join(s['names'])}(L{s['line']})" for s in cl["sanitized"][:3]))
    return " / ".join(parts)


def _args_closure(fn: dict, args: list[dict], cat: str, line: int) -> dict:
    ids, srcs, sans = [], [], []
    for a in args:
        i, s, san = S.effective(a, fn["lang"], cat)
        ids += i
        srcs += s
        sans += san
    cl = closure(fn, ids, srcs, cat)
    for s in sans:
        cl["sanitized"].append({"var": "(인자)", "line": line, "text": s["text"], "names": [s["name"]]})
    return cl


class Tracer:
    def __init__(self, g: Graph):
        self.g = g

    def _fn_label(self, fid: str) -> str:
        fn = self.g.funcs.get(fid)
        if not fn:
            return fid
        return f"{fn['cls'] + '.' if fn['cls'] else ''}{fn['name']}"

    def _auth(self, fid: str) -> dict:
        return self.g.auth.get(fid) or {"status": "UNKNOWN", "decisive": None, "evidence": []}

    def _entry_terminal(self, fid: str) -> tuple[str, list[dict]]:
        e = self.g.entries[fid]
        ex = self.g.exposure.get(fid, {"status": "INTERNAL", "matches": []})
        au = self._auth(fid)
        ad = au.get("decisive") or {}
        steps = [{"kind": "entry", "fid": fid, "repo": e["repo"], "file": e["file"], "line": e["line"],
                  "code": e["code"], "confidence": e["confidence"],
                  "label": f"{e['method']} {e['path']}",
                  "detail": f"{e['framework']} 진입점" + (f" / {e['note']}" if e["note"] else ""),
                  "auth": au["status"], "auth_detail": ad.get("detail", ""),
                  "auth_evidence": au.get("evidence", [])}]
        status = ex["status"]
        if status == "EXTERNAL":
            m = ex["matches"][0]
            r = m["route"]
            steps.append({"kind": "route", "repo": r["repo"], "file": r["file"], "line": 0,
                          "code": f"{r['kind']}: {r['path']} → {r['target']}", "confidence": "high",
                          "label": f"{r['kind']} {r['path']}",
                          "detail": " / ".join(x for x in [f"백엔드 prefix {m['backend_prefix']}", m["transform"],
                                                           m["via"], f"필터: {r.get('filters')}" if r.get("filters")
                                                           else ""] if x),
                          "alternatives": [f"{x['route']['kind']} {x['route']['path']} ({x['route']['repo']})"
                                           for x in ex["matches"][1:]]})
            steps.append({"kind": "internet", "label": "외부 (Internet)"})
        elif status == "FRONTEND_CALLED":
            fe = ex["frontend_callers"][0]
            steps.append({"kind": "frontend", "fid": fe["src"], "repo": fe["repo"], "file": fe["file"],
                          "line": fe["line"], "code": fe["code"], "confidence": fe["confidence"],
                          "label": "프론트엔드 호출 " + self._fn_label(fe["src"]), "detail": fe["reason"]})
            steps.append({"kind": "internet", "label": "브라우저 (외부)"})
        elif status == "DIRECT_FILE":
            steps.append({"kind": "internet", "label": "외부 (웹서버 직접 접근 추정)"})
            return "DIRECT_FILE", steps
        if status in ("INTERNAL", "NOT_ROUTED"):
            return ("NOT_ROUTED" if status == "NOT_ROUTED" else "INTERNAL_ENTRY"), steps
        return status, steps

    def trace(self, start_fid: str, first_step: dict, idents: list[str], sources: list[str],
              cat: str = "", params: set | None = None, pre_sanitized: list | None = None) -> dict | None:
        g = self.g
        fn = g.funcs[start_fid]
        if params is not None:
            cl = _empty()
            cl["params"] = set(params)
            cl["sources"] = set(sources)
        else:
            cl = closure(fn, idents, sources, cat)
        cl["sanitized"] = (pre_sanitized or []) + cl["sanitized"]
        terminals, pruned = [], []
        if not _has(cl):
            if cl["sanitized"]:
                s0 = cl["sanitized"][0]
                return self._finalize([{"verdict": "SANITIZED", "confidence": "high", "source": False, "steps": [
                    {**first_step, "flow": _flow_text(fn, cl)},
                    {"kind": "sanitizer", "repo": fn["repo"], "file": fn["file"], "line": s0["line"],
                     "code": s0["text"], "label": "sanitizer " + "/".join(s0["names"]), "confidence": "high",
                     "detail": f"'{s0['var']}' 값이 {'/'.join(s0['names'])} 를 거침 ({cat} 기준 안전 처리)"}]}], [], 1)
            if fn["kind"] != "file":
                return None
        first_step = {**first_step, "flow": _flow_text(fn, cl)}
        q = deque()

        def push(fid, ncl, path, conf, src_hit):
            if ncl["sources"] or src_hit:
                q.append((fid, "reach", frozenset(), path, conf, True))
            elif ncl["params"]:
                q.append((fid, "taint", frozenset(ncl["params"]), path, conf, False))
            elif ncl["fields"] or ncl["unknown"]:
                q.append((fid, "reach", frozenset(), path, _min_conf(conf, "low"), False))
            else:
                q.append((fid, "reach", frozenset(), path, conf, False))

        push(start_fid, cl, [first_step], "high", False)
        seen = set()
        states = 0
        while q and len(terminals) < MAX_TERMINALS:
            fid, mode, idx, path, conf, src_hit = q.popleft()
            key = (fid, mode, idx)
            if key in seen:
                continue
            seen.add(key)
            states += 1
            if states > MAX_STATES or len(path) > MAX_DEPTH:
                terminals.append({"verdict": "LIMIT", "steps": path, "confidence": conf, "source": src_hit})
                continue
            cur = g.funcs[fid]
            if fid in g.entries:
                verdict, tsteps = self._entry_terminal(fid)
                terminals.append({"verdict": verdict, "steps": path + tsteps,
                                  "confidence": min([conf] + [s.get("confidence", "high") for s in tsteps],
                                                    key=lambda c: CONF_RANK.get(c, 3)),
                                  "source": src_hit or bool(idx) or mode == "taint",
                                  "auth": tsteps[0].get("auth", "UNKNOWN")})
                if verdict in ("EXTERNAL", "FRONTEND_CALLED", "DIRECT_FILE"):
                    continue
                callers = [e for e in g.rev.get(fid, []) if e["type"] in ("http", "event")]
                path = path + [tsteps[0]]
            else:
                callers = g.rev.get(fid, [])
            if not callers:
                if fid not in g.entries:
                    terminals.append({"verdict": "NO_CALLER", "steps": path + [{
                        "kind": "stop", "label": "호출자 없음", "repo": cur["repo"], "file": cur["file"],
                        "line": cur["line"],
                        "detail": "정적으로 찾은 호출자가 없음: 미사용 코드, 리플렉션/DI/이벤트로 호출, 마이그레이션 중 "
                                  "끊긴 연결, 또는 아직 지원하지 않는 프레임워크의 진입점일 수 있음"}],
                                      "confidence": conf, "source": src_hit})
                continue
            for e in callers[:60]:
                caller = g.funcs.get(e["src"])
                if caller is None:
                    continue
                new_conf = _min_conf(conf, e.get("confidence", "medium"))
                if mode == "reach":
                    ncl = _empty()
                    flow = "도달성만 추적 (값 흐름은 이미 확인됨)" if src_hit else "도달성만 추적"
                else:
                    call = g.calls[e["call_idx"]] if "call_idx" in e else None
                    if e.get("all_params") or call is None:
                        ncl = _empty()
                        ncl["params"] = set(range(len(caller["params"])))
                        if not ncl["params"]:
                            ncl["unknown"] = {"?"}
                    else:
                        args = []
                        if e["type"] in ("http", "event") or e.get("args_all"):
                            args = call["args"]
                        elif e.get("mybatis_args_from"):
                            args = call["args"][e["mybatis_args_from"]:]
                        else:
                            for i in idx:
                                pname = cur["params"][i] if i < len(cur["params"]) else None
                                named = [a for a in call["args"] if a.get("name") and a.get("name") == pname]
                                if named:
                                    args += named
                                elif i < len(call["args"]) and not call["args"][i].get("name"):
                                    args.append(call["args"][i])
                        if not args:
                            ncl = _empty()
                            ncl["unknown"] = {"?"}
                        elif all(a["literal"] for a in args):
                            pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"],
                                           "why": "상수만 전달"})
                            continue
                        else:
                            ncl = _args_closure(caller, args, cat, e["line"])
                    flow = _flow_text(caller, ncl)
                    if not _has(ncl):
                        if ncl["sanitized"]:
                            s0 = ncl["sanitized"][0]
                            terminals.append({"verdict": "SANITIZED", "confidence": new_conf, "source": False,
                                              "steps": path + [{
                                                  "kind": e["type"], "fid": e["src"], "repo": caller["repo"],
                                                  "file": e["file"], "line": e["line"], "code": e["code"],
                                                  "confidence": e.get("confidence", "medium"),
                                                  "label": self._fn_label(e["src"]), "reason": e.get("reason", ""),
                                                  "flow": flow}, {
                                                  "kind": "sanitizer", "repo": caller["repo"], "file": caller["file"],
                                                  "line": s0["line"], "code": s0["text"], "confidence": "high",
                                                  "label": "sanitizer " + "/".join(s0["names"]),
                                                  "detail": f"'{s0['var']}' 값이 {'/'.join(s0['names'])} 를 거침"}]})
                        else:
                            pruned.append({"fid": e["src"], "file": e["file"], "line": e["line"], "code": e["code"],
                                           "why": "상수/지역 상수만 전달"})
                        continue
                step = {"kind": e["type"], "fid": e["src"], "repo": caller["repo"], "file": e["file"],
                        "line": e["line"], "code": e["code"], "confidence": e.get("confidence", "medium"),
                        "label": self._fn_label(e["src"]), "reason": e.get("reason", ""), "flow": flow}
                if mode == "reach":
                    q.append((e["src"], "reach", frozenset(), path + [step], new_conf, src_hit))
                else:
                    push(e["src"], ncl, path + [step], new_conf, False)
        return self._finalize(terminals, pruned, states)

    @staticmethod
    def _finalize(terminals, pruned, states):
        if not terminals:
            return None
        terminals.sort(key=lambda t: (VERDICT_RANK[t["verdict"]], t["source"], CONF_RANK.get(t["confidence"], 0),
                                      -AUTH_WEIGHT.get(t.get("auth", "UNKNOWN"), 1) * -1, -len(t["steps"])),
                       reverse=True)
        best = terminals[0]
        return {"verdict": best["verdict"], "verdict_label": VERDICT_LABEL[best["verdict"]],
                "confidence": best["confidence"], "source_confirmed": any(t["source"] for t in terminals),
                "auth": best.get("auth", "UNKNOWN"), "auth_label": AUTH_LABEL.get(best.get("auth", "UNKNOWN")),
                "sanitized_paths": sum(1 for t in terminals if t["verdict"] == "SANITIZED"),
                "paths": terminals[:12], "path_count": len(terminals), "pruned": pruned[:20],
                "pruned_count": len(pruned), "states": states}

    def trace_sink(self, sink: dict) -> dict | None:
        fn = self.g.funcs[sink["fid"]]
        first = {"kind": "sink", "fid": sink["fid"], "repo": sink["repo"], "file": sink["file"], "line": sink["line"],
                 "code": sink["code"], "confidence": "high", "label": f"[{sink['cat']}] {self._fn_label(sink['fid'])}",
                 "detail": sink["detail"]}
        cat = sink["cat"]
        if sink.get("taint_params") is not None:
            tp = set(sink["taint_params"]) or set(range(len(fn["params"])))
            res = self.trace(sink["fid"], first, [], [], cat, params=tp)
        else:
            ids, srcs, sans = [], [], []
            for a in sink["args"]:
                i, s, san = S.effective(a, fn["lang"], cat)
                ids, srcs, sans = ids + i, srcs + s, sans + san
            pre = [{"var": "(sink 인자)", "line": sink["line"], "text": x["text"], "names": [x["name"]]} for x in sans]
            res = self.trace(sink["fid"], first, ids, srcs, cat, pre_sanitized=pre)
        if res is None:
            return None
        score = S.SEV_WEIGHT.get(sink["sev"], 2) * VERDICT_WEIGHT[res["verdict"]] * \
            (1.3 if res["source_confirmed"] else 1.0) * {"high": 1.0, "medium": 0.85, "low": 0.65}[res["confidence"]] * \
            AUTH_WEIGHT.get(res["auth"], 1.0)
        return {"id": f"{sink['repo']}:{sink['file']}:{sink['line']}:{sink['rule']}", "sink": sink,
                "category": S.CATEGORIES.get(sink["cat"], sink["cat"]), "score": round(score, 2), **res,
                "fn_label": self._fn_label(sink["fid"]), "lang": fn["lang"]}

    def trace_location(self, repo: str, file: str, line: int) -> dict | None:
        """사용자가 지정한 위치(repo/file:line)를 sink로 보고 추적."""
        cands = [f for f in self.g.funcs.values() if f["repo"] == repo and f["file"] == file
                 and f["line"] <= line <= f["end_line"]]
        if not cands:
            return None
        fn = min(cands, key=lambda f: f["end_line"] - f["line"])
        call = next((c for c in self.g.calls if c["caller"] == fn["id"] and c["line"] == line), None)
        code = call["code"] if call else ""
        sink = {"fid": fn["id"], "rule": "manual", "cat": "CUSTOM", "sev": "high", "file": file, "line": line,
                "code": code, "repo": repo, "args": [a for a in (call["args"] if call else []) if not a["literal"]],
                "detail": "사용자 지정 위치"}
        if not sink["args"]:
            sink["taint_params"] = list(range(len(fn["params"])))
        return self.trace_sink(sink)


def wrapper_candidates(g: Graph, findings: list[dict]) -> list[dict]:
    """sink 를 감싸는 래퍼 함수 후보: 파라미터가 그대로 sink 로 가고, 호출자가 여러 곳."""
    out = {}
    for f in findings:
        s0 = f["paths"][0]["steps"][0]
        fid = s0.get("fid")
        fn = g.funcs.get(fid) if fid else None
        if not fn or fn["kind"] in ("file", "anon", "mybatis", "procedure") or "파라미터" not in (s0.get("flow") or ""):
            continue
        callers = {e["src"] for e in g.rev.get(fid, []) if e["type"] == "call"}
        if len(callers) < 2:
            continue
        m = re.search(r"#(\d+)", s0.get("flow", ""))
        fam = S.family(fn["lang"])
        o = out.setdefault(fid, {"fid": fid, "repo": fn["repo"], "file": fn["file"], "line": fn["line"],
                                 "label": (fn["cls"] + "." if fn["cls"] else "") + fn["name"], "cat": f["sink"]["cat"],
                                 "callers": len(callers), "sink_code": f["sink"]["code"],
                                 "yaml": (f"- id: wrapper-{fn['name'].lower()}\n  cat: {f['sink']['cat']}\n  sev: "
                                          f"{f['sink']['sev']}\n  fam: {fam}\n  names: [{fn['name']}]\n"
                                          + (f"  recv: \"(?i){fn['cls']}\"\n" if fn["cls"] else "")
                                          + f"  args: [{m.group(1) if m else 0}]\n")})
        o["callers"] = max(o["callers"], len(callers))
    return sorted(out.values(), key=lambda x: -x["callers"])


def trace_all(g: Graph) -> list[dict]:
    t = Tracer(g)
    out = []
    for i, s in enumerate(g.sinks):
        r = t.trace_sink(s)
        if r:
            out.append(r)
        if (i + 1) % 500 == 0:
            print(f"[trace] {i + 1}/{len(g.sinks)}")
    out.sort(key=lambda f: f["score"], reverse=True)
    cnt: dict[str, int] = defaultdict(int)
    au: dict[str, int] = defaultdict(int)
    for f in out:
        cnt[f["verdict"]] += 1
        au[f["auth"]] += 1
    g.wrappers = wrapper_candidates(g, out)
    print(f"[trace] 결과 {len(out)}건 {dict(cnt)} / 인증 {dict(au)} / 래퍼 후보 {len(g.wrappers)}개")
    from . import coverage
    g.coverage = coverage.compute(g, out)
    coverage.print_summary(g.coverage)
    return out
