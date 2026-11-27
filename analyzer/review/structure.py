"""AI 레포 구조 분석 / 연결 보정.

레포 하나에 대해 정적 분석이 찾은 연결(HTTP/메시지/라이브러리/라우트), 대상 모르는 호출, 설정의 주소,
레포 안 폴더 간 호출 흐름을 주고 AI 가 파일을 열어 확인하며
  - 역할 / 레포 간 관계 / 내부 호출 구조를 정리 (repo_notes.jsonl)
  - 놓치거나 틀린 연결을 보정 제안 (corrections.jsonl, proposed → 사람이 승인하면 재분석 때 반영)
"""
from __future__ import annotations

import os
import re
from collections import Counter

from . import store
from .agent import DISCOVER_TOOLS, Workspace, _loop
from .llm import Client

STRUCTURE_SYSTEM = """너는 여러 레포로 나뉜 서비스의 구조를 정리하는 담당이다. 레포 하나와, 정적 분석이 찾은 연결 정보를 받는다.
목표:
1) 이 레포가 무슨 역할인지, 어떤 레포를 어떻게 부르고(HTTP/메시지/공통 라이브러리/DB/프로시저) 누가 이 레포를 부르는지 정리
2) 레포 안의 호출 구조(진입점 → 서비스 → 데이터 접근 계층 등 주요 흐름)를 정리
3) 정적 분석이 놓치거나 틀린 연결을 찾아 보정 제안:
   - 대상 모르는 HTTP 호출/라우트의 실제 대상 레포 → propose_alias(설정의 서비스 이름/호스트 → 레포) 또는 propose_link
   - 설정/환경변수/게이트웨이/배포 파일에서 보이는 레포 간 연결 → propose_link (가능하면 src/dst 함수까지)
   - 리플렉션/DI/이벤트 등으로 빠진 내부 호출, 엉뚱한 대상으로 이어진 호출 → propose_edge
원칙: 실제 파일(설정, 코드)을 열어 확인한 것만 제안하고 근거(파일:라인)를 적는다. 확인 못 한 것은 finish 의 relations 에 '추정'으로만 남긴다.
다 정리했으면 finish 로 summary(역할과 관계 요약), role, call_structure(내부 호출 구조), relations(레포 관계 목록)를 제출한다. 한국어로 쓴다."""

STRUCTURE_TOOLS = [t for t in DISCOVER_TOOLS if t["name"] not in ("report_candidate", "finish")] + [
    {"name": "propose_link", "description": "레포 간 연결 보정 제안 (src/dst 함수를 알면 함께, 모르면 레포만).",
     "parameters": {"type": "object", "properties": {
         "src_repo": {"type": "string"}, "dst_repo": {"type": "string"},
         "kind": {"type": "string", "description": "http / event / library / db / procedure / gateway / config / other"},
         "etype": {"type": "string", "enum": ["http", "event", "call"]},
         "src": {"type": "string", "description": "(선택) 호출하는 함수 fid"},
         "dst": {"type": "string", "description": "(선택) 호출되는 함수 fid"},
         "reason": {"type": "string"}, "file": {"type": "string"}, "line": {"type": "integer"}},
         "required": ["src_repo", "dst_repo", "kind", "reason"]}},
    {"name": "propose_alias", "description": "설정/코드에 나오는 서비스 이름이나 호스트가 어떤 레포인지 제안 (대상 모르는 호출/라우트 해결).",
     "parameters": {"type": "object", "properties": {"name": {"type": "string"}, "repo": {"type": "string"},
                                                     "reason": {"type": "string"}, "file": {"type": "string"},
                                                     "line": {"type": "integer"}},
                    "required": ["name", "repo", "reason"]}},
    {"name": "propose_edge", "description": "함수 간 호출 관계 보정 제안.",
     "parameters": {"type": "object", "properties": {"op": {"type": "string", "enum": ["add_edge", "remove_edge"]},
                                                     "src": {"type": "string"}, "dst": {"type": "string"},
                                                     "etype": {"type": "string", "enum": ["call", "http", "event"]},
                                                     "reason": {"type": "string"}, "file": {"type": "string"},
                                                     "line": {"type": "integer"}},
                    "required": ["op", "src", "dst", "reason"]}},
    {"name": "finish", "description": "정리 결과 제출.",
     "parameters": {"type": "object", "properties": {
         "summary": {"type": "string"}, "role": {"type": "string"}, "call_structure": {"type": "string"},
         "relations": {"type": "array", "items": {"type": "object", "properties": {
             "repo": {"type": "string"}, "direction": {"type": "string", "enum": ["calls", "called_by", "shares"]},
             "kind": {"type": "string"}, "how": {"type": "string"}, "evidence": {"type": "string"},
             "certainty": {"type": "string", "enum": ["확인", "추정"]}}}}},
         "required": ["summary"]}},
]


def structure_packet(state, repo: str) -> str:
    g = state.g
    inv = g.inventory.get(repo, {})
    sysid = (g.systems.get("by_repo") or {}).get(repo, "")
    lines = [f"# 레포 {repo}",
             f"역할 추정: {inv.get('role', '?')} / 언어: {inv.get('primary_language', '?')} / 프레임워크: {', '.join(inv.get('frameworks', []))}",
             f"서비스 별칭: {', '.join(sorted(g.aliases.get(repo, [])))} / 시스템: {sysid}"]
    out_e, in_e, samples = Counter(), Counter(), {}
    for e in g.edges:
        if e["type"] not in ("http", "event", "call"):
            continue
        sr, dr = g.funcs[e["src"]]["repo"], g.funcs[e["dst"]]["repo"]
        if sr == dr or repo not in (sr, dr):
            continue
        k = (sr, dr, e["type"])
        (out_e if sr == repo else in_e)[k] += 1
        samples.setdefault(k, f"{state.fn_label(e['src'])} -> {state.fn_label(e['dst'])} @ {e.get('file')}:{e.get('line')} "
                              f"({(e.get('reason') or '')[:80]})")
    lines.append("\n## 이 레포가 부르는 곳 (정적 분석)")
    lines += [f"- {k[1]} [{k[2]}] {v}건 예: {samples[k]}" for k, v in out_e.most_common(40)] or ["- 없음"]
    lines.append("\n## 이 레포를 부르는 곳")
    lines += [f"- {k[0]} [{k[2]}] {v}건 예: {samples[k]}" for k, v in in_e.most_common(40)] or ["- 없음"]
    rt = [r for r in g.edge_routes if repo in g._route_target_repos(r)][:20]
    if rt:
        lines.append("\n## 이 레포로 들어오는 라우트")
        lines += [f"- {r['kind']} {r['path']} -> {r.get('target')} ({r['repo']}/{r['file']})" for r in rt]
    own = [r for r in g.edge_routes if r["repo"] == repo][:30]
    if own:
        lines.append("\n## 이 레포가 정의한 라우트")
        lines += [f"- {r['kind']} {r['path']} -> {r.get('target')} (대상 {', '.join(sorted(g._route_target_repos(r))) or '못 찾음'})"
                  for r in own]
    hu = [h for h in g.http_unlinked if h["repo"] == repo][:40]
    if hu:
        lines.append("\n## 대상을 못 찾은 HTTP 호출 (보정 대상)")
        lines += [f"- {h['file']}:{h['line']} {h['code'][:120]} | URL: {h['url'][:100]} | {h['reason']}" for h in hu]
    um = [u for u in g.unmatched_routes if u["repo"] == repo][:30]
    if um:
        lines.append("\n## 대상을 못 찾은 라우트 (보정 대상)")
        lines += [f"- {u['kind']} {u['path']} -> {u['target']} (호스트 {u['host']}, 비슷한 이름 {', '.join(u['suggest'])})" for u in um]
    cfg = g.configs.get(repo) or {}
    urlish = [(k, v) for k, v in cfg.items() if isinstance(v, str) and
              re.search(r"(?i)https?://|lb://|:\d{2,5}\b|host|url|uri|endpoint|topic|queue", k + " " + v)][:50]
    if urlish:
        lines.append("\n## 설정에서 보이는 주소/토픽")
        lines += [f"- {k} = {str(v)[:120]}" for k, v in urlish]
    dirs = Counter()
    for e in g.edges:
        if e["type"] != "call":
            continue
        a, b = g.funcs[e["src"]], g.funcs[e["dst"]]
        if a["repo"] == repo == b["repo"]:
            da, db = os.path.dirname(a["file"]), os.path.dirname(b["file"])
            if da != db:
                dirs[(da, db)] += 1
    if dirs:
        lines.append("\n## 레포 안의 폴더 간 호출 (정적 분석, 많은 순)")
        lines += [f"- {a} -> {b}: {n}건" for (a, b), n in dirs.most_common(30)]
    ents = [e for e in g.entries.values() if e["repo"] == repo]
    lines.append(f"\n## 진입점 {len(ents)}개 (일부)")
    lines += [f"- {e['method']} {e['path']} ({e['file']})" for e in ents[:60]]
    un = Counter(u["name"] for u in g.unresolved if g.funcs.get(u.get("caller"), {}).get("repo") == repo)
    if un:
        lines.append("\n## 연결 못 한 호출 이름 (많은 순): " + ", ".join(f"{n}({c})" for n, c in un.most_common(25)))
    others = [f"{r} ({', '.join(sorted(g.aliases.get(r, []))[:4])})" for r in sorted(g.aliases) if r != repo]
    lines.append("\n## 다른 레포 목록 (연결 대상 이름은 이 목록의 레포 이름을 그대로 사용)\n" + "\n".join(others[:400]))
    return "\n".join(lines)


def structure_repo(state, repo: str, log=print, stop=lambda: False) -> dict:
    cl = Client()
    ws = Workspace(state)
    props = []
    known = set(state.g.aliases)
    by = f"ai:{cl.model}"
    src_key = "repo:" + repo

    def wrap(make):
        def handler(a):
            try:
                rec = make(a)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
            props.append(rec)
            frm = rec.get("src_repo") or rec.get("name") or rec.get("src")
            to = rec.get("dst_repo") or rec.get("repo") or rec.get("dst")
            log(f"  [ai] + 보정 제안 {rec['op']}: {frm} -> {to}  ({rec['reason']})")
            return {"ok": True, "id": rec["id"]}
        return handler

    def link(a):
        for k in ("src_repo", "dst_repo"):
            if a.get(k) not in known:
                raise ValueError(f"없는 레포: {a.get(k)} (다른 레포 목록의 이름을 그대로 쓰세요)")
        return store.add_correction({**a, "op": "add_link"}, by=by, from_key=src_key)

    def alias(a):
        if a.get("repo") not in known:
            raise ValueError(f"없는 레포: {a.get('repo')}")
        return store.add_correction({**a, "op": "alias"}, by=by, from_key=src_key)

    def edge(a):
        return store.add_correction(a, by=by, from_key=src_key)

    final, trace, usage = _loop(cl, STRUCTURE_SYSTEM, structure_packet(state, repo), STRUCTURE_TOOLS, ws,
                                {"propose_link": wrap(link), "propose_alias": wrap(alias), "propose_edge": wrap(edge),
                                 "finish": lambda a: {"ok": True}}, {"finish"},
                                int(cl.s.get("LLM_DISCOVER_STEPS") or 30), log, stop,
                                "도구 호출 한도에 도달했다. 지금까지 확인한 내용으로 finish 를 호출해라.")
    note = store.add_repo_note(repo, final or {"summary": "(AI 가 정리를 제출하지 않음)"}, by=by)
    return {"repo": repo, "note": note, "proposals": props, "steps": len(trace), "usage": usage}
