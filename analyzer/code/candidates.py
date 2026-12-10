"""검토 대상(후보) 통합 + 사각지대 + AI 용 내보내기.

후보 = 주입형 sink 역추적 결과(판정 전부) + 템플릿 출력 + 로직(인가/필드 추가/상태).
'걸러내기'가 아니라 '우선순위 정렬'만 한다. 낮은 우선순위도 전부 남긴다.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

from ..common import dumps_line, write_json
from .logic import SourceCache, _ev, _key, analyze_logic

PRIO_BY_VERDICT = {"STORED": "P1", "CONFIG": "P3", "CLIENT_SIDE": "P2", "EXTERNAL": "P1", "FRONTEND_CALLED": "P1", "DIRECT_FILE": "P1", "EXPOSURE_UNKNOWN": "P1", "INTERNAL_ENTRY": "P2",
                   "NOT_ROUTED": "P2", "LIMIT": "P2", "NO_CALLER": "P3", "SANITIZED": "P3"}
TYPE_LABEL = {"RACE": "경쟁 조건 / 트랜잭션", "INJECTION": "주입/위험 함수", "TEMPLATE": "템플릿 출력", "AUTHZ": "인증·인가", "MASS_ASSIGN": "필드 추가 요청",
              "CLIENT_STATE": "클라이언트 상태값", "STATE_SKIP": "단계 우회", "STATE_FLOW": "단계 흐름"}
QUESTIONS = {
    "INJECTION": ["경로의 각 단계가 실제 호출 관계인가? (특히 confidence medium/low 엣지)",
                  "중간에 검증/이스케이프/타입 변환이 있는가? 우회 가능한가?",
                  "진입점까지 외부 입력이 실제로 도달하는가? (게이트웨이 라우팅, 인증 포함)"],
    "TEMPLATE": ["출력되는 값이 사용자 입력에서 오는가? (컨트롤러/모델 속성 추적)",
                 "서버/프레임워크 수준 이스케이프가 따로 적용되는가?"],
}


def _injection_candidates(g, findings) -> list[dict]:
    out = []
    for fi, f in enumerate(findings):
        s = f["sink"]
        prio = PRIO_BY_VERDICT.get(f["verdict"], "P2")
        if f["verdict"] == "SANITIZED":
            continue        # 분석기가 안전 처리됨으로 결론 낸 sink — 검토 후보가 아니다 (findings.json 에는 남는다)
        if f["verdict"] == "NO_CALLER" and s.get("sev") == "low":
            continue        # 영향이 낮은 유형인데 도달하는 진입점도 없다 — 검토 후보가 아니다 (findings.json 에는 남는다)
        if s.get("cat") == "LOG":
            prio = "P3"     # 로그 위조 단독은 영향이 낮음(정보성). Log4Shell 은 JNDI 규칙으로 따로 잡는다
        steps = []
        for st in (f["paths"][0]["steps"] if f.get("paths") else []):
            steps.append({k: st.get(k) for k in ("kind", "label", "repo", "file", "line", "reason", "flow", "confidence", "code")
                          if st.get(k) not in (None, "")})
        ev = [_ev("sink", s.get("detail", ""), s["repo"], s["file"], s["line"], s.get("code", ""))]
        for st in steps:
            if st.get("file"):
                ev.append(_ev("path:" + st["kind"], (st.get("label") or "") + (f" — {st['reason']}" if st.get("reason") else ""),
                              st.get("repo", ""), st["file"], st.get("line") or 0, st.get("code", "")))
        out.append({
            "key": _key("INJECTION", s["repo"], s["file"], f.get("fn_label", ""), s["cat"], (s.get("code") or "").strip()),
            "type": "INJECTION", "cat": s["cat"], "priority": prio, "score": round(f.get("score", 0), 2),
            "title": f"{s['cat']} — {f.get('fn_label', '')} ({f.get('verdict_label', f['verdict'])})",
            "repo": s["repo"], "file": s["file"], "line": s["line"], "fid": s.get("fid") or f.get("fid", ""),
            "fn": f.get("fn_label", ""), "finding_idx": fi,
            "entry": None, "flags": [f"판정 {f['verdict']}", f"신뢰도 {f['confidence']}", f"경로 {f.get('path_count', 0)}개"] +
            ([f"인증 {f['auth']}"] if f.get("auth") else []) + ([f"검증 거친 경로 {f['sanitized_paths']}개"] if f.get("sanitized_paths") else []),
            "evidence": ev, "facts": {"verdict": f["verdict"], "confidence": f["confidence"], "rule": s.get("rule"),
                                      "sev": s.get("sev"), "source_confirmed": f.get("source_confirmed"), "auth": f.get("auth"),
                                      "path_count": f.get("path_count"), "path": steps},
            "questions": QUESTIONS["INJECTION"], "request_template": "",
        })
    return out


def _template_candidates(g) -> list[dict]:
    out = []
    for t in g.templates:
        # Ruby/Go/C# 소스는 값 추적 엔진이 sanitizer·바인딩까지 보고 판정한다 → 줄 단위 Semgrep 템플릿의 같은 유형은 쓰지 않음
        # (where("x LIKE ?", …) / Shellwords.escape 를 줄 정규식이 오탐하던 문제)
        if t["file"].endswith((".rb", ".go", ".cs")) and t["rule"].startswith(("sg-", "rb-", "go-", "cs-")) and \
                t["cat"] in ("SQLI", "CMDI", "PATH", "LFI", "SSRF", "XSS", "DESER", "REDIRECT", "CODE", "SSTI", "XXE", "NOSQLI"):
            continue
        prio = "P1" if "request" in t["rule"] or "param" in t["rule"] or t["cat"] == "SSTI" else "P2"
        if t["rule"] == "jsp-scriptlet":
            prio = "P3"
        extra = []
        if t["cat"] in ("MASS_ASSIGN", "AUTHZ") and prio != "P3":
            # 역할(관리자) 검사가 있는 진입점 안의 권한 필드 지정은 의도된 관리 기능 (POST /admin/users/:id/role + requireAdmin)
            la = getattr(g, "_logic", None)
            enc = [f for f in g.funcs_in_file(t["repo"], t["file"]) if f.get("kind") != "file"
                   and f["line"] <= t["line"] <= (f.get("end_line") or f["line"])]
            enc.sort(key=lambda f: (f.get("end_line") or f["line"]) - f["line"])
            prof = (getattr(la, "_profiles", {}) or {}).get(enc[0]["id"]) if (la and enc) else None
            # 관리자/스태프 역할 검사만 인정 (소유자 확인 뒤 403 거부는 역할 검사가 아님: crAPI 주문 수정)
            admin_role = prof and any(r.get("kind") != "deny" and re.search(r"(?i)admin|staff|superuser|manager|operator",
                                                                           (r.get("detail") or "") + " " + (r.get("code") or ""))
                                      for r in prof["role"])
            if admin_role:
                prio = "P3"
                extra = ["역할/권한 검사가 있는 진입점 안 (의도된 관리 기능일 가능성)"]
        out.append({
            "key": _key("TEMPLATE", t["repo"], t["file"], t["rule"], t["code"].strip()),
            "type": "TEMPLATE", "cat": t["cat"], "priority": prio, "score": 5 if prio == "P1" else 3 if prio == "P2" else 1,
            "title": f"{t['cat']} — {t['desc']}", "repo": t["repo"], "file": t["file"], "line": t["line"], "fid": "",
            "fn": t["file"].split("/")[-1], "entry": None, "flags": [t["desc"]] + extra,
            "evidence": [_ev("template", t["desc"], t["repo"], t["file"], t["line"], t["code"])],
            "facts": {"rule": t["rule"]}, "questions": QUESTIONS["TEMPLATE"], "request_template": "",
        })
    return out


def _attach_requests(g, cands):
    """주입/템플릿 후보에 진입점 기준 요청 템플릿과 외부 입력 목록을 붙인다 (DAST 가 바로 쓰도록)"""
    la = getattr(g, "_logic", None)
    profiles = getattr(g, "entry_profiles", None) or {}
    if la is None:
        return
    for c in cands:
        if c["type"] != "INJECTION":
            continue
        ent = next((st for st in (c["facts"].get("path") or []) if st.get("kind") == "entry"), None)
        efid = next((st.get("fid") for st in (c["facts"].get("path") or []) if st.get("kind") in ("entry",) and st.get("fid")), None)
        if efid is None and ent is not None:
            efid = next(iter(g.entries_by_label(ent.get("label") or "")), None)
        p = profiles.get(efid)
        if not p:
            continue
        c["entry"] = la._entry_info(efid, p)
        c["facts"]["inputs"] = p["inputs"]
        try:
            c["request_template"] = la._request(efid, p, mode="plain")
        except Exception:  # noqa: BLE001
            pass


def _mcp_inventory_noise(c: dict) -> bool:
    """MCP 도구/리소스 핸들러는 값 추적의 입력 지점으로 쓴다 (인자를 클라이언트가 정한다).
    HTTP 경로처럼 경로마다 인가를 붙이는 구조가 아니고 인증은 전송 계층에서 한 번 하므로, 진입점마다 만드는
    '기본 인가 확인' 과 업무 흐름용 휴리스틱(상태 건너뜀·경쟁·대량 대입) 후보는 내지 않는다. 구체적 근거가 있는 인가 후보는 남긴다."""
    if (c.get("entry") or {}).get("method") != "MCP":
        return False
    if c.get("type") in ("STATE_SKIP", "MASS_ASSIGN", "RACE"):
        return True
    return c.get("type") == "AUTHZ" and bool((c.get("facts") or {}).get("baseline"))


def build_candidates(g, findings, ckpt_dir=None) -> list[dict]:
    logic = analyze_logic(g, ckpt_dir)
    inj = _injection_candidates(g, findings)
    _attach_requests(g, inj)
    cands = inj + _template_candidates(g) + logic
    rank = {"P1": 0, "P2": 1, "P3": 2}
    seen, out = set(), []
    for c in sorted(cands, key=lambda c: (rank.get(c["priority"], 3), -float(c.get("score") or 0), c["repo"], c["file"], c["line"])):
        if c["key"] in seen:
            continue
        if _mcp_inventory_noise(c):
            continue
        seen.add(c["key"])
        out.append(c)
    g.candidates = out
    return out


# ----------------------------------------------------------------------------- 사각지대
def blind_spots(g, findings) -> dict:
    """정적 분석이 '못 본 곳'. AI/사람이 따로 확인해야 하는 목록."""
    per_repo = defaultdict(lambda: {"parsed_files": 0, "skipped": {}, "unsupported": {}, "unresolved_calls": 0,
                                    "http_unlinked": 0, "unmatched_routes": 0, "not_routed_entries": 0,
                                    "limit_findings": 0, "entries": 0, "resolve_rate": None})
    for repo, b in g.blind.items():
        r = per_repo[repo]
        r["parsed_files"] = b.get("parsed_files", 0)
        r["skipped"] = b.get("skipped_count", {})
        r["unsupported"] = b.get("unsupported", {})
    for u in g.unresolved:
        fn = g.funcs.get(u.get("caller") or u.get("fid") or "", {})
        per_repo[u.get("repo") or fn.get("repo", "?")]["unresolved_calls"] += 1
    for h in g.http_unlinked:
        per_repo[h["repo"]]["http_unlinked"] += 1
    for u in g.unmatched_routes:
        per_repo[u["repo"]]["unmatched_routes"] += 1
    for fid, e in g.entries.items():
        per_repo[e["repo"]]["entries"] += 1
        if (g.exposure.get(fid) or {}).get("status") == "NOT_ROUTED":
            per_repo[e["repo"]]["not_routed_entries"] += 1
    for f in findings:
        if f["verdict"] == "LIMIT":
            per_repo[f["sink"]["repo"]]["limit_findings"] += 1
    cov = getattr(g, "coverage", None) or {}
    for row in cov.get("repos", []) if isinstance(cov.get("repos"), list) else []:
        if row.get("repo") in per_repo:
            per_repo[row["repo"]]["resolve_rate"] = row.get("rate")
    notes = []
    for repo, r in per_repo.items():
        if r["unsupported"] and not r["parsed_files"]:
            notes.append({"repo": repo, "level": "high", "msg": f"지원 안 되는 언어만 있음: {r['unsupported']} → 코드 분석 결과 없음"})
        elif r["unsupported"]:
            notes.append({"repo": repo, "level": "mid", "msg": f"일부 파일 미지원: {r['unsupported']}"})
        if r["skipped"]:
            notes.append({"repo": repo, "level": "mid", "msg": f"건너뛴 파일: {r['skipped']}"})
        if r["parsed_files"] and not r["entries"] and g.role(repo) not in ("frontend", "gateway", "proxy", "infra", "library", "ci", "database", "scripts", "config", "static", "docs"):
            notes.append({"repo": repo, "level": "low", "msg": "진입점을 못 찾음 (라이브러리이거나 지원 안 되는 프레임워크)"})
    try:
        from .modules import analyze_modules_and_specs
        ms = analyze_modules_and_specs(g, g.root)
    except Exception as e:  # noqa: BLE001
        print(f"[modules] 모듈/OpenAPI 분석 실패: {e}")
        ms = {"modules": {}, "openapi": {}}
    for repo, sp in ms["openapi"].items():
        if sp["spec_only"]:
            notes.append({"repo": repo, "level": "high", "msg": f"OpenAPI 스펙에는 있는데 코드에서 진입점을 못 찾은 API {len(sp['spec_only'])}개 "
                          f"(예: {', '.join(o['method'] + ' ' + o['path'] for o in sp['spec_only'][:3])})"})
        if sp["code_only"]:
            notes.append({"repo": repo, "level": "low", "msg": f"스펙에 없는(문서화 안 된) 진입점 {len(sp['code_only'])}개"})
    for repo, mods in ms["modules"].items():
        if repo in per_repo:
            per_repo[repo]["modules"] = len(mods)
    return {"repos": dict(sorted(per_repo.items())), "notes": notes, "modules": ms["modules"], "openapi": ms["openapi"],
            "http_unlinked": g.http_unlinked[:5000], "unmatched_routes": g.unmatched_routes[:2000],
            "unresolved_sample": g.unresolved[:2000],
            "summary": {"repos": len(per_repo), "unsupported_files": sum(sum(r["unsupported"].values()) for r in per_repo.values()),
                        "skipped_files": sum(sum(r["skipped"].values()) for r in per_repo.values()),
                        "unresolved_calls": len(g.unresolved), "http_unlinked": len(g.http_unlinked),
                        "unmatched_routes": len(g.unmatched_routes),
                        "not_routed_entries": sum(r["not_routed_entries"] for r in per_repo.values())}}


# ----------------------------------------------------------------------------- AI 내보내기
def _snippets(src: SourceCache, c: dict, ctx=6, max_blocks=10) -> list[dict]:
    blocks, seen = [], set()
    locs = [(c["repo"], c["file"], c["line"])] + [(e.get("repo"), e.get("file"), e.get("line")) for e in c.get("evidence", [])]
    for repo, file, line in locs:
        if not repo or not file or not line or (repo, file, line // (ctx * 2)) in seen:
            continue
        seen.add((repo, file, line // (ctx * 2)))
        ls = src.lines(repo, file)
        if not ls:
            continue
        s, e = max(1, line - ctx), min(len(ls), line + ctx)
        blocks.append({"repo": repo, "file": file, "start": s, "focus": line,
                       "code": "\n".join(f"{i:>5}{'>' if i == line else ' '} {ls[i - 1]}" for i in range(s, e + 1))})
        if len(blocks) >= max_blocks:
            break
    return blocks


def write_ai_export(g, cands: list[dict], blind: dict, out: Path) -> None:
    ai = out / "ai"
    ai.mkdir(parents=True, exist_ok=True)
    src = SourceCache(g.root)
    with open(ai / "candidates.jsonl", "w", encoding="utf-8") as fh:
        for c in cands:
            fh.write(dumps_line({**c, "type_label": TYPE_LABEL.get(c["type"], c["type"]), "snippets": _snippets(src, c)}) + "\n")
    with open(ai / "entries.jsonl", "w", encoding="utf-8") as fh:
        for fid, p in (getattr(g, "entry_profiles", None) or {}).items():
            fh.write(dumps_line({"fid": fid, "method": p["entry"].get("method"), "path": p["entry"].get("path"),
                                 "repo": p["entry"].get("repo"), "file": p["entry"].get("file"), "line": p["entry"].get("line"),
                                 "framework": p["entry"].get("framework"), "exposure": p["exposure"], "external_paths": p["ext_paths"],
                                 "auth": p["auth"]["status"], "auth_evidence": (p["auth"].get("evidence") or [])[:3],
                                 "inputs": p["inputs"], "role_checks": p["role"][:5], "principal_uses": p["principal"][:5],
                                 "owner_compares": p["owner_cmp"][:5], "data": [{k: v for k, v in d.items() if k != "fid"} for d in p["data"][:20]],
                                 "state_actions": p["state_actions"][:10], "session_reads": p["sess_r"][:10],
                                 "session_writes": p["sess_w"][:10], "siblings": p.get("siblings", [])}) + "\n")
    with open(ai / "functions.jsonl", "w", encoding="utf-8") as fh:
        for fid, fn in g.funcs.items():
            fh.write(dumps_line({"id": fid, "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "end_line": fn.get("end_line"),
                                 "name": fn["name"], "cls": fn.get("cls"), "kind": fn["kind"], "lang": fn["lang"],
                                 "params": fn.get("params"), "entry": bool(g.entries.get(fid))}) + "\n")
    with open(ai / "edges.jsonl", "w", encoding="utf-8") as fh:
        for e in g.edges:
            fh.write(dumps_line({k: e.get(k) for k in ("src", "dst", "type", "confidence", "reason", "how", "repo", "file", "line", "code")
                                 if e.get(k) not in (None, "")}) + "\n")
    with open(ai / "unresolved.jsonl", "w", encoding="utf-8") as fh:
        for u in g.unresolved:
            fh.write(dumps_line(u) + "\n")
    with open(ai / "dropped.jsonl", "w", encoding="utf-8") as fh:      # 후보에서 빠진 항목 (다시 확인용)
        for d in getattr(g, "dropped", None) or []:
            fh.write(dumps_line(d) + "\n")
    write_json(ai / "blindspots.json", blind)
    guide = (Path(__file__).resolve().parent.parent / "review" / "AI_GUIDE.md")
    if guide.exists():
        (ai / "AI_GUIDE.md").write_text(guide.read_text(encoding="utf-8"), encoding="utf-8")
    (ai / "verdicts.example.jsonl").write_text(json.dumps({
        "key": cands[0]["key"] if cands else "<후보 key>", "verdict": "CONFIRMED", "confidence": "high",
        "reason": "근거 요약", "evidence": [{"repo": "...", "file": "...", "line": 1, "note": "..."}],
        "corrections": [{"op": "add_edge", "src": "<repo::file::Cls.method>", "dst": "<repo::file::Cls.method>",
                         "reason": "리플렉션으로 호출됨", "file": "...", "line": 1}], "by": "my-ai"}, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(f"[ai] AI 검증용 데이터 → {ai} (후보 {len(cands)}개, 함수 {len(g.funcs):,}, 엣지 {len(g.edges):,})")
