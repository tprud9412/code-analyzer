"""AI 분석 기록: 대시보드 밖에서 AI 가 스킬로 분석한 결과를 대시보드가 알아서 찾아 보여 주게 한다.

  검토 팩(skills/review_pack.py · feature_pack.py)을 만들면 그 폴더가 여기 등록된다. AI 가 그 폴더에 answers_*.json 을 쓰면
  대시보드가 다음에 볼 때 읽는다 (가져오기를 누를 필요 없음). 팩 없이 분석했으면 skills/save_review.py 가 결과를 등록한다.

~/.code-analyzer/runs/ai/<기록 id>.json   팩 폴더·소스·분석 결과의 위치. 팩 없이 등록한 것은 결과도 여기에 든다.

- 위치와 끄는 방법은 작업 기록(history.py)과 같다: CA_HISTORY_DIR, CA_NO_HISTORY=1. 임시 폴더의 팩은 남기지 않는다.
- 사람이 내린 판정이 있으면 AI 답으로 바꾸지 않는다.
- 답 파일은 자료로만 읽는다. 답에 적힌 파일 경로는 소스 폴더 안일 때만 연다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

from .. import history
from ..common import read_source
from ..repos import one
from . import plain, settle

MAX_FILE = 8 * 1024 * 1024
# 스킬이 쓰는 답 → 대시보드 판정. FINDING/MISSING 은 AI 혼자 본 것이라 '취약 확인' 이 아니라 '가능성 높음' 으로 둔다
VERDICT = {"TP": "CONFIRMED", "CONFIRMED": "CONFIRMED", "FINDING": "LIKELY", "MISSING": "LIKELY", "LIKELY": "LIKELY", "FP": "FALSE_POSITIVE",
           "FALSE_POSITIVE": "FALSE_POSITIVE", "OK": "FALSE_POSITIVE", "LIMITED": "FALSE_POSITIVE", "N/A": "FALSE_POSITIVE", "NA": "FALSE_POSITIVE",
           "UNSURE": "UNSURE", "NEEDS_DYNAMIC": "NEEDS_DYNAMIC"}
BAD = ("CONFIRMED", "LIKELY", "NEEDS_DYNAMIC")
_cache: dict = {}


def folder() -> Path:
    return history.folder() / "ai"


def _load(p: Path) -> dict | None:
    return history._read(p)


def _write(rec: dict) -> None:
    folder().mkdir(parents=True, exist_ok=True)
    p = folder() / f"{rec['id']}.json"
    tmp = p.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, p)


def register(kind: str, root: Path | str = "", analysis: Path | str = "", pack: Path | str = "", name: str = "", model: str = "",
             items: list | None = None, summary: str = "", sid: str = "") -> str | None:
    """기록을 만들고 id 를 돌려준다. 같은 팩 폴더는 같은 기록이다. 실패해도 하던 일은 계속한다 (None)."""
    pack = str(Path(pack).resolve()) if pack else ""
    if history._skip(Path(pack or root or ".").resolve()):
        return None
    if sid and not re.fullmatch(r"[\w\-]+", sid):
        raise ValueError("기록 id 형식 오류")
    try:
        sid = sid or ("pack-" + hashlib.sha1(pack.lower().encode("utf-8")).hexdigest()[:12] if pack
                      else "ai-" + time.strftime("%Y%m%d-%H%M%S") + "-" + os.urandom(2).hex())
        old = _load(folder() / f"{sid}.json") or {}
        run = (_load(Path(analysis) / "run.json") or {}).get("run_id", "") if analysis else ""
        rec = {"id": sid, "kind": kind or old.get("kind") or "direct", "pack": pack or old.get("pack", ""),
               "root": str(Path(root).resolve()) if root else old.get("root", ""),
               "analysis": str(Path(analysis).resolve()) if analysis else old.get("analysis", ""), "run_id": run or old.get("run_id", ""),
               "name": name or old.get("name", ""), "model": model or old.get("model", ""), "summary": summary or old.get("summary", ""),
               "created": time.time() if pack or not old else old.get("created"), "items": (old.get("items") or []) + (items or [])}
        _write(rec)
        return sid
    except OSError as e:
        print(f"[ai] 분석 기록을 남기지 못함: {e}", file=sys.stderr)
        return None


def parse(text: str):
    """AI 가 쓴 답: JSON, ```json 울타리로 감싼 JSON, 한 줄에 하나인 JSONL"""
    t = text.lstrip("\ufeff").strip()
    if t.startswith("```"):
        t = t.split("\n", 1)[-1].rsplit("```", 1)[0].strip()
    try:
        return json.loads(t)
    except ValueError:
        rows = [json.loads(x) for x in t.splitlines() if x.strip()]
        if not rows:
            raise
        return rows


def _s(v, n=4000) -> str:
    return (v if isinstance(v, str) else "" if v is None else json.dumps(v, ensure_ascii=False))[:n]


def _line(v) -> tuple[str, int]:
    """'src/a.py:12' · 'a.py:12-20' · 12 → (파일, 줄)"""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return "", int(v)
    m = re.match(r"^\s*`?([^\s`:]*):?(\d+)", _s(v, 400))
    return (m[1] if m and not m[1].isdigit() else "", int(m[2])) if m else ("", 0)


def _own_stop(a: dict, ref: dict) -> bool:
    """멈추는 줄이 그 묶음의 처리 함수 안에 있는가 — 그러면 같은 확인 함수를 지나는 다른 주소가 막힌다는 뜻이 아니다"""
    file, n = _line(a.get("stop"))
    return bool(n and int(ref.get("start") or 0) <= n <= int(ref.get("end") or 0) and (not file or str(ref.get("file") or "").endswith(file.replace("\\", "/"))))


def norm(a: dict, ref: dict) -> dict:
    """답 하나(팩 · 기능 목록 · 직접 등록 모두) → 화면에 쓰는 모양. ref = 팩 index.json 의 그 묶음"""
    f = a.get("finding") if isinstance(a.get("finding"), dict) else {}
    raw = _s(a.get("verdict"), 40).strip().upper()
    v = VERDICT.get(raw.split("|")[0].strip().replace(" ", "_"), "UNSURE")
    known = [k for k in ref.get("keys") or [] if isinstance(k, str)]
    given = a.get("keys")
    keys = [k for k in (given if isinstance(given, (list, dict)) else [a.get("key")]) if isinstance(k, str) and re.fullmatch(r"[0-9a-f]{6,40}", k)]
    keys = [k for k in keys if not known or k in known]
    each = {k: VERDICT.get(_s(given[k], 40).strip().upper(), "UNSURE") for k in keys} if isinstance(given, dict) else {}          # 후보마다 적은 결론
    mine = [k for k in keys if settle.side(each.get(k, v)) == settle.side(v)]
    others = {k: each[k] for k in keys if k not in mine} if mine else {}
    keys = mine or known
    held = ref.get("with") if isinstance(ref.get("with"), dict) and not _own_stop(a, ref) else {}          # 같은 확인 함수를 지나서 한 번에 물은 주소들
    others.update({w: x for k, x in list(others.items()) for w in held.get(k) or []})
    keys = [*keys, *(w for k in keys for w in held.get(k) or [] if w not in others)]
    lf, ln = _line(f.get("line", a.get("line")))
    file = _s(f.get("file") or a.get("file") or (ref.get("file") if ref else lf), 400).replace("\\", "/")
    if ref and (ref.get("fn") or lf and not file.endswith(lf)):        # 기능 목록의 line 은 막는 줄이다 → 기능이 있는 자리를 가리킨다
        ln = 0
    why = [_s(f.get("why") or a.get("reason") or a.get("why"))]
    if a.get("line") and not f and ref:
        why.append("확인한 줄: " + _s(a["line"], 300))
    if f.get("input") or a.get("input"):
        why.append("통과하는 입력: " + _s(f.get("input") or a.get("input"), 1000))
    why += [f"{name}: {_s(a[k], n)}" for k, name, n in (("attack", "공격 순서", 1500), ("stop", "멈추는 줄", 300), ("need", "더 있어야 하는 것", 600))
            if a.get(k) and not (k == "need" and _s(a[k]).strip().startswith("없"))]
    if isinstance(a.get("extra"), list) and (more := [x for x in a["extra"] if isinstance(x, dict) and x.get("file")]):
        why.append("함께 적은 다른 위험 (따로 확인하기 전): " + " / ".join(f"{_s(x.get('category'), 20)} {_s(x['file'], 200)}:{_s(x.get('line'), 20)} {_s(x.get('what'), 300)}" for x in more[:6]))
    if not why[0] and isinstance(a.get("steps"), dict):
        why[0] = " / ".join(f"{k}) {_s(x, 400)}" for k, x in a["steps"].items())
    cat = _s(f.get("category") or f.get("cat") or a.get("category") or a.get("cat") or (ref.get("cats") or [ref.get("kind", "")] if ref else [""])[0], 30)
    app = APP.get(str(ref.get("kind") or ""), "")
    extra = {"no": _s(ref["no"], 40)} if ref.get("no") else {}            # 점검표의 항목 번호
    if a.get("steps") and why[0] and isinstance(a["steps"], dict):
        why.append("확인한 순서: " + " / ".join(f"{k}) {_s(x, 300)}" for k, x in a["steps"].items()))
    how = a.get("how") if a.get("how") in settle.HOW else ""             # skills/cross_check.py 가 여러 답을 맞춘 결론
    if how in ("independent", "judge") and v == "LIKELY":               # 혼자 본 것이 아니라 두 번 이상 확인했다
        v = "CONFIRMED"
    cs = {"consensus": {"how": how, "how_label": settle.HOW[how], "agree": how in ("independent", "judge"), "talk": a["talk"][:6]}} if how and isinstance(a.get("talk"), list) else {}
    return {**plain.fields(a, f), **cs, **extra, "id": _s(a.get("packet") or a.get("id"), 40), "answer": raw, "verdict": v, "keys": keys, "others": others, "file": file,
            "line": ln or int(ref.get("start") or ref.get("line") or 0), "cat": "MOBILE" if app else cat.upper(), "fn": _s(ref.get("name") or ref.get("fn"), 200),
            "title": _s(a.get("title") or f.get("title") or (f"{app}: {ref.get('fn')}" if app else ref.get("fn") if extra else ""), 200), "reason": "\n".join(x for x in why if x)}


# 앱에서 볼 자리(skills/feature_pack.py --kinds app)의 갈래 → 화면에 쓰는 말
APP = {"link": "밖에서 열리는 화면", "web": "웹뷰 · 내준 기능", "key": "암호 · 열쇠", "bio": "생체 인증 · 앱 잠금", "store": "저장 · 로그아웃", "net": "인증서 · 토큰", "act": "중요한 기능", "guard": "변조 대응"}


def _files(pack: Path) -> list[Path]:
    try:
        return sorted(p for p in pack.iterdir() if p.is_file() and re.fullmatch(r"(answers|verdicts|findings)[\w\-]*\.jsonl?", p.name))
    except OSError:
        return []


def _stage(pack: Path) -> str:
    """다시 보기(cross_check.py)가 어디까지 왔는지"""
    if (pack / "final.json").is_file():
        return "합의까지 마침"
    for sub, label in (("settle", "갈린 결론 합의"), ("second", "두 번째 검토")):
        n = (_load(pack / sub / "index.json") or {}).get("batches")
        if n:
            return f"{label} 중 ({len(_files(pack / sub))}/{n})"
    return ""


def _rows(d) -> list:
    if isinstance(d, list):
        return d
    if isinstance(d, dict):
        for k in ("packets", "items", "answers", "findings", "results"):
            if isinstance(d.get(k), list):
                return d[k]
        return [d] if d.get("verdict") else []
    return []


def read(rec: dict) -> dict:
    """기록 하나의 지금 상태 + 항목. 파일이 그대로면 앞서 읽은 것을 쓴다"""
    pack = Path(rec["pack"]) if rec.get("pack") else None
    files = _files(pack) + [p for p in [pack / "final.json"] if p.is_file()] if pack else []          # 맞춘 결론이 뒤에 와서 앞의 답을 대신한다
    stage = _stage(pack) if pack else ""
    sig = [len(rec.get("items") or []), rec.get("created"), stage]
    for p in files + ([pack / "index.json"] if pack else []):
        try:
            st = p.stat()
            sig.append((p.name, st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append((p.name, 0, 0))
    sig = hashlib.sha1(repr(sig).encode()).hexdigest()[:12]
    hit = _cache.get(rec["id"])
    if hit and hit["sig"] == sig:
        return hit
    index = (_load(pack / "index.json") if pack else None) or {}
    refs = {x["id"]: x for x in (index.get("packets") or []) + (index.get("items") or []) if isinstance(x, dict) and isinstance(x.get("id"), str)}
    items, errors, models, at = [], [], [], rec.get("created") or 0
    by_id: dict = {}
    for src, rows in [("", rec.get("items") or [])] + [(p, None) for p in files]:
        if rows is None:
            try:
                st = src.stat()
                if st.st_size > MAX_FILE:
                    raise ValueError("파일이 너무 큼")
                d = parse(src.read_text(encoding="utf-8", errors="replace"))
                at = max(at, st.st_mtime)
                if isinstance(d, dict):
                    models = (models if src.name != "final.json" else []) + [_s(d.get("model") or d.get("by"), 200)]
                rows = _rows(d)
            except (OSError, ValueError) as e:
                errors.append(f"{src.name}: 읽지 못함 ({str(e)[:120]}) — 쓰는 중이면 다음에 다시 읽습니다")
                continue
        for a in rows:
            if not isinstance(a, dict) or not a.get("verdict"):
                continue
            x = norm(a, refs.get(_s(a.get("packet") or a.get("id"), 40), {}))
            if x["id"] and x["id"] in by_id:
                items[by_id[x["id"]]] = x           # 같은 묶음에 다시 답했으면 뒤의 것
                continue
            if x["id"]:
                by_id[x["id"]] = len(items)
            items.append(x)
    n: dict = {}
    for x in items:
        n[x["verdict"]] = n.get(x["verdict"], 0) + 1
    res = {"sig": sig, "stage": stage, "items": items, "errors": errors, "counts": n, "answered": len(items),
           "expected": max(len(refs), len(items)) if pack else len(items), "updated": at,
           "model": " · ".join(dict.fromkeys(m for m in models if m)) or rec.get("model", ""), "missing": bool(pack and not pack.is_dir())}
    _cache[rec["id"]] = res
    return res


def records() -> list[dict]:
    d = folder()
    if not d.is_dir():
        return []
    r = [x for x in (_load(p) for p in d.glob("*.json")) if x and isinstance(x.get("id"), str)]
    return sorted(r, key=lambda x: x.get("created") or 0, reverse=True)[:300]


def _known(state) -> dict:
    """소스 폴더 기준 경로 → (레포, 레포 안 경로)"""
    out = {}
    for repo, f in state.files:
        out[f"{repo}/{f}"] = (repo, f)
        out.setdefault(f, (repo, f))
    return out


def _same_source(rec: dict, state) -> bool:
    if rec.get("run_id") and rec["run_id"] == state.run_id:
        return True
    if not rec.get("root") or not state.root:
        return False
    base = Path(state.root).resolve()           # 레포 하나를 골라 분석했으면 root 는 그 상위 폴더이고, 스킬에는 고른 폴더를 그대로 준다
    return rec["root"].lower() in {str(base).lower(), str(base / one(getattr(state, "only", None))).lower()}


def sync(state) -> str:
    """새 답을 지금 불러온 분석의 판정·후보에 붙인다. 돌려주는 값 = 기록 전체의 지문 (화면 새로고침용)"""
    from . import store as RV
    recs = records()
    data = [(r, read(r)) for r in recs]
    sig = hashlib.sha1("".join(r["id"] + d["sig"] for r, d in data).encode()).hexdigest()[:12]
    want = (sig, state.run_id, len(getattr(state, "code_candidates", None) or []))
    if state.g is None or RV.REVIEW_DIR is None or getattr(state, "_ai_synced", None) == want:
        return sig
    cur = RV.verdicts()
    done = {h.get("sid") for v in cur.values() for h in v["history"]}
    added, files = 0, None
    for rec, d in reversed(data):
        same = _same_source(rec, state)
        for i, x in enumerate(d["items"]):
            keys = [k for k in x["keys"] if k in state.cand_by_key]
            if len(keys) > 1 and x["verdict"] in BAD:       # 한 묶음에 후보가 여럿이면 답에 적힌 유형의 후보에만 붙인다
                keys = [k for k in keys if state.cand_by_key[k].get("cat") == x["cat"]] or keys
            if not keys and same and x["file"] and x["line"]:       # 분석기가 이미 올린 자리면 그 후보에 붙인다
                files = files if files is not None else _known(state)
                keys = [c["key"] for c in state.code_candidates if (c["repo"], c["file"]) == files.get(x["file"]) and c.get("cat") == x["cat"]
                        and abs((c.get("line") or 0) - x["line"]) <= 1][:1]
            extra = {"sid": f"{rec['id']}#{x['id'] or i}#{hashlib.sha1((x['verdict'] + x['reason']).encode()).hexdigest()[:8]}", "session": rec["id"], **{k: x[k] for k in ("summary", "locations", "access", "request", "consensus") if x.get(k)}}
            if not keys and same and x["verdict"] in BAD and x["file"] and not x.get("no") and extra["sid"] not in done:      # 점검표의 답은 점검표에 보인다 (checklist)
                files = files if files is not None else _known(state)
                at = files.get(x["file"])
                if not at:
                    continue
                title = x["title"] or f"{x['cat'] or 'AI'} {x['fn'] or at[1].rsplit('/', 1)[-1]}:{x['line']}"
                c = RV.add_ai_candidate({"type": "INJECTION" if x["cat"] in _INJ else "MOBILE" if x["cat"] == "MOBILE" else "OTHER", "cat": x["cat"] or "OTHER", "title": title, "repo": at[0],
                                         "file": at[1], "line": x["line"], "reason": x["reason"], "priority": "P1" if x["verdict"] == "CONFIRMED" else "P2",
                                         "sid": rec["id"], "summary": x.get("summary", ""), "access": x.get("access"), "request_template": x.get("request", "")}, by=d["model"] or "AI 스킬")
                keys, added = [c["key"]], added + 1
            rest = {k: w for k, w in x["others"].items() if k in state.cand_by_key and k not in keys}          # 같은 묶음에서 결론이 다른 후보
            for k, w in [*((k, x["verdict"]) for k in keys), *rest.items()]:
                if extra["sid"] in done and any(h.get("sid") == extra["sid"] for h in cur.get(k, {}).get("history", [])):
                    continue
                if (cur.get(k, {}).get("current") or {}).get("source") == "manual":
                    continue                        # 사람이 정한 것은 그대로 둔다
                r = RV.add_verdict(k, w, x["reason"], "skill", d["model"] or "AI 스킬", "", None, {"sid": extra["sid"], "session": rec["id"]} if k in rest else extra)
                e = cur.setdefault(k, {"history": []})
                e["history"].append(r)
                e["current"] = r
    if added:
        state._merge_ai_candidates()
    state._ai_synced = want
    return sig


_INJ = {"SQLI", "NOSQLI", "CMDI", "CODE", "SSRF", "PATH", "LFI", "DESER", "XSS", "SSTI", "XXE", "REDIRECT", "PROTO", "LDAP", "XPATH", "REFLECT", "UPLOAD"}
KIND = {"review": "검토 팩", "features": "기능 점검 팩", "direct": "직접 분석", "llm": "대시보드 AI 검증", "chat": "AI 채팅", "import": "파일로 받은 판정"}


def checklist(state) -> dict:
    """지금 불러온 소스의 앱 점검표에 AI 가 답한 것: 항목 번호 → 결론"""
    out = {}
    for rec in reversed(records()):                       # 새 기록이 앞의 것을 대신한다
        if _same_source(rec, state):
            for x in read(rec)["items"]:
                if x.get("no"):
                    out[x["no"]] = {"verdict": x["verdict"], "answer": x["answer"], "reason": x["reason"][:1500], "summary": x.get("summary", ""), "session": rec["id"], "how": (x.get("consensus") or {}).get("how_label", "")}
    return out


def _head(r: dict, d: dict) -> dict:
    return {**{k: r.get(k) for k in ("id", "kind", "name", "root", "pack", "run_id", "created", "summary")}, "kind_label": KIND.get(r.get("kind"), "AI 분석"),
            "stage": d.get("stage", ""), **{k: d[k] for k in ("counts", "answered", "expected", "updated", "model", "errors", "missing")}}


def _inside(state) -> list[tuple[dict, dict]]:
    """대시보드 안에서 한 AI 검증 · 채팅 · 파일로 받은 판정도 날짜별로 같은 목록에 보인다"""
    from . import store as RV
    g: dict = {}
    for k, v in (RV.verdicts() if RV.REVIEW_DIR else {}).items():
        for h in v["history"]:
            src = "llm" if h.get("source") == "llm-consensus" else h.get("source")
            if src in ("llm", "chat", "import"):
                g.setdefault((src, time.strftime("%Y-%m-%d", time.localtime(h.get("at") or 0))), {})[k] = h
    out = []
    for (src, day), hs in g.items():
        items, n = [], {}
        for k, h in hs.items():
            c = (state.cand_by_key if state.g is not None else {}).get(k) or {}
            n[h["verdict"]] = n.get(h["verdict"], 0) + 1
            items.append({"id": "", "answer": "", "verdict": h["verdict"], "keys": [k], "file": "/".join(x for x in (c.get("repo"), c.get("file")) if x),
                          "line": c.get("line") or 0, "at": [c["repo"], c["file"]] if c else None, "cat": c.get("cat", ""), "fn": "", "title": c.get("title", ""), "reason": h.get("reason", ""), **plain.fields(h)})
        t = max(h.get("at") or 0 for h in hs.values())
        out.append(({"id": f"in-{src}-{day}", "kind": src, "name": "", "root": "", "created": t}, {
            "items": items, "errors": [], "counts": n, "answered": len(items), "expected": len(items), "updated": t, "missing": False,
            "model": " · ".join(sorted({h.get("by") or "" for h in hs.values()} - {""}))[:120]}))
    return out


def listing(state) -> list[dict]:
    rows = [_head(r, read(r)) for r in records()] + [_head(r, d) for r, d in _inside(state)]
    return sorted(rows, key=lambda x: x["updated"] or 0, reverse=True)


def _excerpt(root: str, file: str, line: int) -> list | None:
    """소스 폴더 안의 파일일 때만 그 줄 앞뒤를 읽는다"""
    if not root or not file or not line:
        return None
    base = Path(root).resolve()
    try:
        p = (base / file).resolve()
        if not p.is_file() and file.startswith(base.name + "/"):        # 소스 폴더로 레포 하나를 줬는데 답에는 레포 이름부터 적혀 있다
            p = (base / file[len(base.name) + 1:]).resolve()
        if not p.is_relative_to(base) or not p.is_file() or p.stat().st_size > 3 * 1024 * 1024:
            return None
        ls = read_source(p).splitlines()
    except (OSError, ValueError):
        return None
    a = max(1, line - 6)
    return [[i, ls[i - 1][:400]] for i in range(a, min(len(ls), line + 8) + 1)]


def borrow(state, repo: str, file: str, line: int) -> dict:
    """같은 함수에 있는 분석기 후보가 이미 알아낸 들어가는 길과 보낼 요청 → {access, request, request_note}"""
    if state.g is None:
        return {}
    for c in getattr(state, "code_candidates", None) or []:
        if (c["repo"], c["file"]) == (repo, file) and (c.get("access") or c.get("request_template")):
            fn = state.g.funcs.get(c.get("fid") or "") or {}
            if fn.get("line", c["line"]) <= line <= (fn.get("end_line") or c["line"]):
                return {"access": c.get("access"), "request": c.get("request_template") or "", "request_note": c.get("request_note") or []}
    return {}


def detail(state, sid: str) -> dict | None:
    if not re.fullmatch(r"[\w\-]+", sid or ""):
        return None
    pair = next(((r, d) for r, d in _inside(state) if r["id"] == sid), None) if sid.startswith("in-") else None
    if pair is None:
        r = _load(folder() / f"{sid}.json")
        if not r or r.get("id") != sid:
            return None
        pair = r, read(r)
    r, d = pair
    order = {v: i for i, v in enumerate(("CONFIRMED", "LIKELY", "NEEDS_DYNAMIC", "UNSURE", "FALSE_POSITIVE"))}
    rows, n = [], 0
    ai = {(c["repo"], c["file"], c["line"]): c["key"] for c in state.candidates if c.get("origin") == "ai"} if state.g is not None else {}
    known = _known(state) if state.g is not None and _same_source(r, state) else {}
    for x in sorted(d["items"], key=lambda x: order.get(x["verdict"], 9))[:3000]:
        y = {**x, "key": next((k for k in x["keys"] if state.g is not None and k in state.cand_by_key), None)}
        at = known.get(x["file"])
        if at:
            y["at"] = list(at)          # 화면에서 눌러 소스를 열 수 있게
        if not y["key"] and at:
            y["key"] = ai.get((*at, x["line"]))
        if x["verdict"] != "FALSE_POSITIVE":
            c = (state.cand_by_key.get(y["key"]) if state.g is not None else None) or {}
            b = {"access": c.get("access"), "request": c.get("request_template"), "request_note": c.get("request_note")} if c.get("access") else borrow(state, *at, x["line"]) if at else {}
            if b.get("access") and (b["access"].get("found") or not y.get("access")):       # 코드에서 확인한 길이 AI 가 적은 것보다 우선
                y["access"] = b["access"]
            if b.get("request") and not y.get("request"):
                y["request"], y["request_note"] = b["request"], b.get("request_note")
        y["locations"] = [{**p, **(dict(zip(("repo", "file"), known[p["file"]])) if p["file"] in known else {})} for p in y.get("locations") or []]
        if x["verdict"] != "FALSE_POSITIVE" and n < 300:
            y["code"], n = _excerpt(r.get("root", ""), x["file"], x["line"]), n + 1
        rows.append(y)
    return {**_head(r, d), "items": rows, "loaded": bool(known) or sid.startswith("in-")}
