"""검증 결과 저장소 (분석을 다시 돌려도 유지된다).

output/review/verdicts.jsonl     후보 key 별 판정 기록 (AI/사람/가져오기). 마지막 기록이 현재 판정.
output/review/corrections.jsonl  호출 관계 보정 (엣지 추가/삭제, 진입점 추가). 상태: proposed / accepted / rejected
  - accepted 인 보정만 다음 분석 때 그래프에 반영된다.
"""
from __future__ import annotations

import json
import re
import secrets
import threading
import time
from pathlib import Path

from . import plain

VERDICTS = {"CONFIRMED": "취약 확인", "LIKELY": "가능성 높음", "NEEDS_DYNAMIC": "동적 확인 필요",
            "FALSE_POSITIVE": "취약 아님", "UNSURE": "판단 보류"}
OPS = {"add_edge", "remove_edge", "add_entry", "add_link", "alias", "add_sanitizer"}
EDGE_TYPES = {"call", "http", "event"}
_lock = threading.Lock()
REVIEW_DIR: Path | None = None
VERSION = 0          # 판정/후보/보정/메모가 바뀔 때마다 증가 → 대시보드가 보고 새로고침


def set_dir(p: Path) -> None:
    """검증 기록 위치. 실제 저장은 그 상위 폴더의 analyzer.db (SQLite) 에 한다.
    예전 버전의 review/*.jsonl, review/chats/*.json 이 있으면 처음 한 번 DB 로 옮긴다."""
    global REVIEW_DIR
    from .. import db as DBM
    REVIEW_DIR = Path(p)
    REVIEW_DIR.mkdir(parents=True, exist_ok=True)
    d = DBM.open_db(REVIEW_DIR.parent / "analyzer.db")
    n = d.migrate_files(REVIEW_DIR)
    if n:
        print(f"[db] 예전 검증 기록 {n}건을 {d.path} 로 옮김")


def _db():
    from .. import db as DBM
    d = DBM.get()
    if d is None:
        raise RuntimeError("검증 저장소 위치가 설정되지 않았습니다")
    return d


def _append(name: str, rec: dict) -> None:
    global VERSION
    _db().append(name, rec)
    if name != "chats.jsonl":
        with _lock:
            VERSION += 1


def _read(name: str) -> list[dict]:
    if REVIEW_DIR is None:
        return []
    return _db().read(name)


# ----------------------------------------------------------------------------- 판정
def norm_verdict(v: str) -> str:
    v = (v or "").strip().upper().replace(" ", "_")
    alias = {"TRUE_POSITIVE": "CONFIRMED", "VULNERABLE": "CONFIRMED", "TP": "CONFIRMED", "FP": "FALSE_POSITIVE",
             "NOT_VULNERABLE": "FALSE_POSITIVE", "SAFE": "FALSE_POSITIVE", "DYNAMIC": "NEEDS_DYNAMIC",
             "NEEDS_TEST": "NEEDS_DYNAMIC", "UNKNOWN": "UNSURE", "POSSIBLE": "LIKELY", "PROBABLE": "LIKELY",
             "취약": "CONFIRMED", "취약_확인": "CONFIRMED", "가능성_높음": "LIKELY", "동적_확인_필요": "NEEDS_DYNAMIC", "오탐": "FALSE_POSITIVE",
             "취약_아님": "FALSE_POSITIVE", "안전": "FALSE_POSITIVE", "판단_보류": "UNSURE"}
    v = alias.get(v, v)
    if v not in VERDICTS:
        raise ValueError(f"판정 값 오류: {v} (가능: {', '.join(VERDICTS)})")
    return v


def add_verdict(key: str, verdict: str, reason: str = "", source: str = "manual", by: str = "", confidence: str = "",
                evidence: list | None = None, extra: dict | None = None) -> dict:
    if not re.match(r"^[0-9a-f]{6,40}$", key or ""):
        raise ValueError("후보 key 형식 오류")
    rec = {"key": key, "verdict": norm_verdict(plain.text(verdict)), "reason": plain.text(reason)[:8000], "source": source,
           "by": plain.text(by)[:80], "confidence": plain.confidence(confidence), "evidence": plain.evidence(evidence),
           "at": time.time(), **(extra or {})}
    _append("verdicts.jsonl", rec)
    return rec


def verdicts() -> dict[str, dict]:
    """key -> {current, history}"""
    out: dict[str, dict] = {}
    for r in _read("verdicts.jsonl"):
        d = out.setdefault(r.get("key", ""), {"history": []})
        d["history"].append(r)
        d["current"] = r
    return out


def import_jsonl(text: str, by: str = "import") -> dict:
    ok, errors, corr = 0, [], 0
    for n, line in enumerate((text or "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        try:
            r = json.loads(line)
            r = plain.clean(r)
            add_verdict(r["key"], r["verdict"], r.get("reason", ""), "import", r.get("by") or by, r.get("confidence", ""),
                        r.get("evidence"), plain.fields(r))
            ok += 1
            for c in r.get("corrections") or []:
                add_correction(c, by=r.get("by") or by, from_key=r["key"], status="proposed")
                corr += 1
        except (ValueError, KeyError, TypeError) as e:
            errors.append(f"{n}행: {e}")
    return {"imported": ok, "corrections": corr, "errors": errors[:50]}


# ----------------------------------------------------------------------------- 보정
def add_correction(c: dict, by: str = "", from_key: str = "", status: str = "proposed") -> dict:
    c = {k: v if k == "cats" else plain.num(v) if k == "line" else plain.text(v) for k, v in c.items()} if isinstance(c, dict) else {}
    c["cats"] = [c["cats"]] if isinstance(c.get("cats"), str) and c["cats"] else c.get("cats") if isinstance(c.get("cats"), list) else []
    op = c.get("op")
    if op not in OPS:
        raise ValueError(f"보정 op 오류: {op} (가능: {', '.join(sorted(OPS))})")
    if op in ("add_edge", "remove_edge") and not (c.get("src") and c.get("dst")):
        raise ValueError("src, dst 가 필요합니다")
    if op == "add_entry" and not c.get("fid"):
        raise ValueError("fid 가 필요합니다")
    if op == "add_link" and not (c.get("src_repo") and c.get("dst_repo")):
        raise ValueError("src_repo, dst_repo 가 필요합니다")
    if op == "alias" and not (c.get("name") and c.get("repo")):
        raise ValueError("name(서비스 이름/호스트), repo 가 필요합니다")
    if op == "add_sanitizer" and not (c.get("name") and c.get("cats")):
        raise ValueError("name(검증 함수 이름), cats(막는 유형 목록) 가 필요합니다")
    et = (c.get("etype") or ("http" if op == "add_link" else "call")).lower()
    rec = {"id": secrets.token_hex(6), "op": op, "src": c.get("src", ""), "dst": c.get("dst", ""), "fid": c.get("fid", ""),
           "etype": et if et in EDGE_TYPES else "call", "src_repo": c.get("src_repo", ""), "dst_repo": c.get("dst_repo", ""),
           "kind": (c.get("kind") or "")[:30], "name": (c.get("name") or "")[:200], "repo": c.get("repo", ""),
           "method": c.get("method", ""), "path": c.get("path", ""), "reason": (c.get("reason") or "")[:2000],
           "file": c.get("file", ""), "line": c.get("line") or 0, "by": by[:80], "from_key": from_key,
           "cats": [str(x).upper()[:20] for x in (c.get("cats") or [])][:10] if op == "add_sanitizer" else [],
           "recv": (c.get("recv") or "")[:200] if op == "add_sanitizer" else "",
           "lang": (c.get("lang") or "")[:20] if op == "add_sanitizer" else "",
           "status": status, "at": time.time()}
    _append("corrections.jsonl", rec)
    return rec


def apply_sanitizers() -> int:
    """승인된 '프로젝트 고유 검증 함수' 를 sanitizer 규칙으로 등록 (분석 시작 시 호출)"""
    from ..code import sinks as S
    n = 0
    have = {x["id"] for x in S.SANITIZERS}
    for c in corrections():
        if c.get("op") != "add_sanitizer" or c.get("status") != "accepted":
            continue
        sid = f"approved:{c['name']}:{','.join(c.get('cats') or [])}"
        if sid in have:
            continue
        lang = c.get("lang") or "*"
        fam = S.family(lang) if lang != "*" else "*"
        S.sanitizer(sid, fam, [c["name"]], set(c.get("cats") or []), recv=c.get("recv") or None)
        have.add(sid)
        n += 1
    if n:
        print(f"[rules] 승인된 프로젝트 검증 함수 {n}개를 sanitizer 로 반영")
    return n


def set_correction_status(cid: str, status: str) -> None:
    if status not in ("proposed", "accepted", "rejected"):
        raise ValueError("status 오류")
    _append("corrections.jsonl", {"id": cid, "status": status, "at": time.time(), "update": True})


def corrections() -> list[dict]:
    by_id: dict[str, dict] = {}
    for r in _read("corrections.jsonl"):
        if r.get("update"):
            if r["id"] in by_id:
                by_id[r["id"]]["status"] = r["status"]
                by_id[r["id"]]["updated"] = r["at"]
        else:
            by_id[r["id"]] = r
    return sorted(by_id.values(), key=lambda r: -r["at"])


def _resolve_fn(g, spec: str, line: int = 0) -> list[str]:
    spec = (spec or "").strip()
    if spec in g.funcs:
        return [spec]
    base = spec.split("@")[0]
    hits = [f for f in g.funcs if f.split("@")[0] == base]
    if not hits and "::" not in base:   # Cls.method 만 준 경우
        hits = [f for f, fn in g.funcs.items() if ((fn["cls"] + "." if fn["cls"] else "") + fn["name"]) == base]
    if len(hits) > 1 and line:
        hits.sort(key=lambda f: abs(g.funcs[f]["line"] - line))
        hits = hits[:1]
    return hits


def apply_corrections(g) -> int:
    """accepted 보정을 그래프에 반영. Graph.build 에서 호출 엣지 생성 직후 실행된다."""
    n = 0
    for c in corrections():
        if c.get("status") != "accepted":
            continue
        if c["op"] == "alias":
            from ..code.graph import _alias_variants
            repos = g._match_repo(c["repo"]) if hasattr(g, "_match_repo") else [c["repo"]]
            for r in repos:
                g.manual_alias[c["name"].strip()].add(r)
                g.manual_alias[c["name"].strip().lower()].add(r)
                for v in _alias_variants(c["name"]):
                    g.alias_to_repo[v].add(r)
                g.aliases.setdefault(r, set()).add(c["name"])
                n += 1
            continue
        if c["op"] == "add_link":
            g._ai_links = getattr(g, "_ai_links", []) + [(c["src_repo"], c["dst_repo"])]
            n += 1
            if not (c.get("src") and c.get("dst")):
                continue
        if c["op"] in ("add_edge", "add_link"):
            et = c.get("etype") or "call"
            for s in _resolve_fn(g, c["src"], c.get("line", 0)):
                for d in _resolve_fn(g, c["dst"]):
                    fn = g.funcs[s]
                    g._add_edge(s, d, et, file=c.get("file") or fn["file"], line=c.get("line") or fn["line"],
                                code=f"[검증 보정] {c.get('reason', '')}"[:200], confidence="medium",
                                reason=f"검증 보정({c.get('by') or '수동'}): {c.get('reason', '')}", repo=fn["repo"],
                                how="correction", correction=c["id"])
                    n += 1
        elif c["op"] == "remove_edge":
            src, dst = set(_resolve_fn(g, c["src"])), set(_resolve_fn(g, c["dst"]))
            keep = [e for e in g.edges if not (e["src"] in src and e["dst"] in dst)]
            if len(keep) != len(g.edges):
                n += len(g.edges) - len(keep)
                g.edges = keep
                for k in list(g.fwd):
                    g.fwd[k] = [e for e in g.fwd[k] if not (e["src"] in src and e["dst"] in dst)]
                for k in list(g.rev):
                    g.rev[k] = [e for e in g.rev[k] if not (e["src"] in src and e["dst"] in dst)]
        elif c["op"] == "add_entry":
            for f in _resolve_fn(g, c["fid"]):
                g._pending_entries = getattr(g, "_pending_entries", []) + [(f, c)]
                n += 1
    if n:
        print(f"[review] 검증 보정 {n}건 반영")
    return n


def apply_pending_entries(g) -> None:
    for fid, c in getattr(g, "_pending_entries", []):
        if fid not in g.entries:
            fn = g.funcs[fid]
            g._add_entry(fid, c.get("method") or "ANY", c.get("path") or "/", "검증 보정", fn["file"], fn["line"],
                         f"[검증 보정] {c.get('reason', '')}", "medium", "검증 보정으로 추가된 진입점")


# ----------------------------------------------------------------------------- AI 가 추가로 찾은 후보
AI_TYPES = {"INJECTION", "TEMPLATE", "AUTHZ", "MASS_ASSIGN", "CLIENT_STATE", "STATE_SKIP", "STATE_FLOW", "ABUSE", "RACE", "PAY", "CONTRACT", "LLM", "GUARD", "MOBILE", "OTHER"}


def add_ai_candidate(c: dict, by: str = "") -> dict:
    import hashlib
    c = plain.clean(c)
    t = (c.get("type") or "OTHER").upper()
    if t not in AI_TYPES:
        t = "OTHER"
    repo, file = (c.get("repo") or "").strip(), (c.get("file") or "").strip()
    title = (c.get("title") or "").strip()[:200]
    if not repo or not file or not title:
        raise ValueError("repo, file, title 이 필요합니다")
    key = hashlib.sha1(f"AI|{t}|{repo}|{file}|{title}".encode("utf-8")).hexdigest()[:12]
    prio = (c.get("priority") or "P2").upper()
    pl = plain.fields(c)
    rec = {"key": key, "type": t, "cat": (c.get("cat") or t)[:30], "priority": prio if prio in ("P1", "P2", "P3") else "P2",
           "title": title, "repo": repo, "file": file, "line": c.get("line") or 0, "fid": c.get("fid", ""),
           "reason": (c.get("reason") or "")[:4000], "evidence": (c.get("evidence") or [])[:20],
           "questions": (c.get("questions") or [])[:10], "request_template": (c.get("request_template") or "")[:4000],
           "by": by[:80], "at": time.time(), **{k: pl[k] for k in ("summary", "access") if k in pl}, **({"sid": c["sid"]} if c.get("sid") else {})}
    _append("ai_candidates.jsonl", rec)
    return rec


def ai_candidates() -> list[dict]:
    """key 별 마지막 기록. 후보 목록에 합칠 수 있는 형태로 변환."""
    by_key: dict[str, dict] = {}
    for r in _read("ai_candidates.jsonl"):
        by_key[r["key"]] = r
    out = []
    for r in by_key.values():
        out.append({"key": r["key"], "type": r["type"], "cat": r["cat"], "priority": r["priority"],
                    "score": {"P1": 9, "P2": 6, "P3": 3}.get(r["priority"], 5), "title": r["title"], "repo": r["repo"],
                    "file": r["file"], "line": r["line"], "fid": r.get("fid", ""), "fn": r["file"].split("/")[-1],
                    "entry": None, "origin": "ai", "sid": r.get("sid", ""), "flags": ["AI 가 추가로 찾은 후보 (" + (r.get("by") or "AI") + ")", r["reason"][:300]],
                    "evidence": [{"kind": "ai", "detail": e["note"], "repo": e.get("repo") or r["repo"],
                                  "file": e["file"], "line": e["line"], "code": e.get("code", "")}
                                 for e in plain.evidence(r.get("evidence"))] or
                                [{"kind": "ai", "detail": r["reason"][:300], "repo": r["repo"], "file": r["file"], "line": r["line"], "code": ""}],
                    "facts": {"reason": r["reason"], "found_by": r.get("by")}, "questions": r.get("questions") or
                    ["AI 가 제시한 근거가 실제 코드와 맞는가?", "외부 입력이 이 지점까지 도달하는가?"],
                    "summary": r.get("summary", ""), "ai_access": r.get("access"), "request_template": r.get("request_template", "")})
    return out


# ----------------------------------------------------------------------------- 판정 메모리 (과거 오탐/확정 근거, 참고용)
def _norm_code(code: str) -> str:
    c = re.sub(r"\s+", "", code or "")
    c = re.sub(r"\"[^\"]*\"|'[^']*'", "S", c)
    return re.sub(r"\b\d+\b", "N", c)[:200]


def add_memory(cat: str, repo: str, sink_code: str, verdict: str, reason: str, by: str = "", key: str = "",
               scope: str = "repo") -> dict:
    """같은 유형·비슷한 코드에 대한 과거 판정. 검증 에이전트에게 '참고'로만 준다 (자동 제외 안 함 → 미탐 방지)."""
    import hashlib
    rec = {"cat": (cat or "").upper(), "repo": repo, "scope": scope, "fp": hashlib.sha1(_norm_code(sink_code).encode()).hexdigest()[:12],
           "code": (sink_code or "")[:200], "verdict": norm_verdict(verdict), "reason": (reason or "")[:1200], "by": by[:80],
           "key": key, "at": time.time()}
    _append("memory.jsonl", rec)
    return rec


def memories(cat: str, repo: str, sink_code: str, limit: int = 4) -> list[dict]:
    import hashlib
    fp = hashlib.sha1(_norm_code(sink_code).encode()).hexdigest()[:12]
    cat = (cat or "").upper()
    rows = [r for r in _read("memory.jsonl") if r.get("cat") == cat and (r.get("scope") == "global" or r.get("repo") == repo)]
    rows.sort(key=lambda r: (r.get("fp") != fp, -r.get("at", 0)))
    return rows[:limit]


# ----------------------------------------------------------------------------- 레포 구조 메모 (AI 구조 분석 결과)
def add_repo_note(repo: str, note: dict, by: str = "") -> dict:
    note = plain.clean(note)
    rec = {"repo": repo, "summary": (note.get("summary") or "")[:6000], "role": (note.get("role") or "")[:60],
           "relations": [{k: (str(v)[:400] if not isinstance(v, (int, float)) else v) for k, v in r.items()}
                         for r in (note.get("relations") or [])[:60] if isinstance(r, dict)],
           "call_structure": plain.text(note.get("call_structure"))[:6000], "by": by[:80], "at": time.time()}
    _append("repo_notes.jsonl", rec)
    return rec


def repo_notes() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in _read("repo_notes.jsonl"):
        out[r.get("repo", "")] = r
    return out
