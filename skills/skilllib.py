"""스킬 모음집 공통 코드: 유형 파일(types/*.md) 파싱, 색인 만들기, 색인 읽기.

파일 형식 (types/<유형>.md):

    # 제목
    > 분류: SSRF, REQ_PATH · CWE: 918 · 요약: 한 줄
    > 방어 아님: 방어처럼 보이지만 이것만으로는 막지 못하는 것 (세미콜론으로 나눔)
    > 방어: 실제로 막는 것 — 이 줄이 있으면 오탐으로 닫을 수 있다

    ## ssrf.ip-encoding — 섹션 제목
    > 키워드: a, b · CWE: 918 · 분류: SSRF · 규칙: go-http-get · 신호: checkip, isprivate
    - **이슈**: …
    - **정적 탐지**: …
    - **볼 것**: …
    - **AI 지시**: …
    - **오탐 구분**: …
    - **사례**: …

섹션 id 는 `<파일 이름>.<세부 이름>` (소문자·숫자·하이픈). `> ` 줄의 항목은 ` · ` 로 나누고 값은 쉼표로 나눈다.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TYPES = ROOT / "types"
INDEX = ROOT / "index.json"
REQUIRED = ("이슈", "정적 탐지", "볼 것", "AI 지시", "오탐 구분")
META_KEYS = {"키워드": "keywords", "CWE": "cwe", "분류": "cats", "규칙": "rules", "신호": "signals", "요약": "summary"}
_ID_OK = set("abcdefghijklmnopqrstuvwxyz0123456789-")


def _meta(line: str) -> dict:
    out = {}
    for part in line[1:].split(" · "):
        k, sep, v = part.partition(":")
        k = k.strip()
        if not sep or k not in META_KEYS:
            continue
        name = META_KEYS[k]
        out[name] = v.strip() if name == "summary" else [x.strip() for x in v.split(",") if x.strip()]
    return out


def tokens(text: str) -> list:
    """검색용 낱말: 영문·숫자는 소문자 낱말, 한글은 이어진 글자 묶음. 정규식 없이 한 번 훑는다."""
    out, cur = [], ""
    for ch in text.lower():
        if ch.isalnum() or ch in "_$":
            cur += ch
        else:
            if cur:
                out.append(cur)
            cur = ""
    if cur:
        out.append(cur)
    return out


def parse_file(path: Path) -> tuple:
    """(유형 정보, 섹션 목록, 오류 목록)"""
    lines = io.open(path, encoding="utf-8").read().split("\n")
    stem = path.stem
    info = {"id": stem, "file": f"types/{path.name}", "title": "", "cats": [], "cwe": [], "summary": ""}
    secs, errs, cur = [], [], None
    for no, ln in enumerate(lines, 1):
        if ln.startswith("# ") and not info["title"]:
            info["title"] = ln[2:].strip()
        elif ln.startswith("## "):
            head = ln[3:].strip()
            sid, sep, title = head.partition(" — ")
            sid = sid.strip()
            if not sep or not sid.startswith(stem + ".") or not set(sid.replace(".", "")) <= _ID_OK or sid.count(".") != 1:
                errs.append(f"{path.name}:{no} 섹션 제목 형식이 아님 ('## {stem}.<이름> — 제목'): {head[:60]}")
                cur = None
                continue
            cur = {"id": sid, "type": stem, "file": info["file"], "line": no, "title": title.strip(), "keywords": [], "cwe": [],
                   "cats": [], "rules": [], "signals": [], "fields": [], "body": []}
            secs.append(cur)
        elif cur is None and ln.startswith("> 방어 아님:"):
            info["not_defense"] = ln.split(":", 1)[1].strip()
        elif cur is None and ln.startswith("> 방어:"):
            info["defense"] = ln.split(":", 1)[1].strip()
        elif ln.startswith("> "):
            m = _meta(ln)
            if cur is None:
                info["cats"] = m.get("cats", info["cats"])
                info["cwe"] = m.get("cwe", info["cwe"])
                info["summary"] = m.get("summary", info["summary"])
            else:
                for k, v in m.items():
                    if k != "summary":
                        cur[k] = v
        elif cur is not None:
            cur["body"].append(ln)
            if ln.startswith("- **"):
                name = ln[4:].split("**", 1)[0]
                cur["fields"].append(name)
    if not info["title"]:
        errs.append(f"{path.name}: 첫 줄 제목(# …)이 없음")
    for k, nm in (("not_defense", "방어 아님"), ("defense", "방어")):
        if not info.get(k):
            errs.append(f"{path.name}: 머리말에 '> {nm}: …' 줄이 없음")
    seen = set()
    for s in secs:
        if s["id"] in seen:
            errs.append(f"{path.name}:{s['line']} 섹션 id 중복: {s['id']}")
        seen.add(s["id"])
        miss = [f for f in REQUIRED if f not in s["fields"]]
        if miss:
            errs.append(f"{path.name}:{s['line']} {s['id']} 에 빠진 항목: {', '.join(miss)}")
        if not s["keywords"]:
            errs.append(f"{path.name}:{s['line']} {s['id']} 에 키워드가 없음")
        if not s["cats"]:
            s["cats"] = list(info["cats"])
        if not s["cwe"]:
            s["cwe"] = list(info["cwe"])
        s["signals"] = [x.lower().replace("_", "") for x in s["signals"]]
    return info, secs, errs


def build() -> tuple:
    """types/*.md → 색인(dict), 오류 목록. 색인에는 섹션 요약과 낱말·분류·규칙·CWE·신호별 역색인이 들어간다."""
    types, sections, errs = [], [], []
    for p in sorted(TYPES.glob("*.md")):
        info, secs, e = parse_file(p)
        info["sections"] = [s["id"] for s in secs]
        types.append(info)
        sections += secs
        errs += e
    inv: dict = {"token": {}, "cat": {}, "rule": {}, "cwe": {}, "signal": {}}

    def add(kind, key, sid, weight=1):
        d = inv[kind].setdefault(key, {})
        d[sid] = d.get(sid, 0) + weight

    out_secs = {}
    for s in sections:
        sid = s["id"]
        for t in tokens(s["title"]) + tokens(sid.replace(".", " ").replace("-", " ")):
            add("token", t, sid, 5)
        for kw in s["keywords"]:
            for t in tokens(kw):
                add("token", t, sid, 3)
        for t in set(tokens("\n".join(s["body"]))):
            add("token", t, sid, 1)
        for c in s["cats"]:
            add("cat", c.upper(), sid)
        for r in s["rules"]:
            add("rule", r, sid)
        for c in s["cwe"]:
            add("cwe", c.replace("CWE-", ""), sid)
        for g in s["signals"]:
            add("signal", g, sid)
        out_secs[sid] = {k: s[k] for k in ("type", "file", "line", "title", "keywords", "cwe", "cats", "rules", "signals")}
    return {"version": 1, "types": types, "sections": out_secs, "inv": inv}, errs


def load() -> dict:
    return json.loads(io.open(INDEX, encoding="utf-8").read())


def rubric(idx: dict, cat: str) -> tuple:
    """분류(cat)에 맞는 유형의 (방어 아님, 방어). 분류를 첫 번째로 적은 유형을 먼저 고른다."""
    cat = (cat or "").upper()
    best = None
    for t in idx["types"]:
        cs = [c.upper() for c in t.get("cats") or []]
        if cat in cs and (best is None or cs.index(cat) < best[0]):
            best = (cs.index(cat), t)
    return (best[1].get("not_defense", ""), best[1].get("defense", "")) if best else ("", "")


def section_text(idx: dict, sid: str) -> str:
    """섹션 본문을 파일에서 바로 읽는다 (색인에는 본문을 싣지 않는다 — 색인은 작게, 본문은 원본에서)."""
    s = idx["sections"][sid]
    lines = io.open(ROOT / s["file"], encoding="utf-8").read().split("\n")
    out = [lines[s["line"] - 1]]
    for ln in lines[s["line"]:]:
        if ln.startswith("## ") or ln.startswith("# "):
            break
        out.append(ln)
    return "\n".join(out).rstrip()


def register_pack(kind: str, root, analysis, pack) -> str | None:
    """만든 팩을 대시보드의 'AI 분석 기록' 에 알린다. AI 가 이 폴더에 쓴 answers_*.json 은 대시보드가 알아서 읽는다.
    스킬 폴더만 따로 복사해 쓰면 분석기가 없으므로 조용히 넘어간다."""
    if not pack:
        return None
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from analyzer.review import sessions
        sid = sessions.register(kind, root, analysis, pack)
    except ImportError:
        return None
    if sid:
        print("답(answers_*.json)을 이 폴더에 쓰면 대시보드 'AI 분석 기록' 에 자동으로 나타난다")
    return sid
