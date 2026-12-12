"""회차 비교: 이전 분석 결과와 비교해 신규 취약점만 골라낸다.

코드 diff(줄 번호)로 비교하면 기능 추가·리팩터링으로 줄이 밀릴 때마다 같은 취약점이 '신규'로 쏟아진다.
그래서 취약점 자체의 지문(fingerprint)으로 비교한다 — 줄 번호와 설명 문구(분석기 고도화로 바뀜)는 쓰지 않는다.
(GitHub code scanning 의 SARIF partialFingerprints 와 같은 생각: 정규화한 코드 줄 해시 + 위치 이름)

지문 구성 : 종류(type) · 범주(cat) · 규칙(rule) · 레포 · 파일 · 함수 이름 · 진입점(메서드+경로) · 근거 코드 줄(공백 제거 해시)
대조 순서 (이전 회차 항목은 한 번씩만 짝지음):
  1) 전부 같음                         → same     (같은 취약점: 줄만 밀린 경우 포함)
  2) 파일 경로만 다름 (파일 이동/이름 변경) → same
  3) 같은 함수·같은 종류인데 근거 코드가 바뀜 → changed  (코드가 달라졌으니 다시 볼 대상)
  4) 어디에도 없음                       → new
이전 회차에만 있는 항목                    → gone     (해소되었거나 코드가 사라짐)
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from pathlib import Path

_FN_LINE = re.compile(r"@\d+$")
_WS = re.compile(r"\s+")


def _norm_code(code: str) -> str:
    return _WS.sub("", code or "")


def _code_hash(code: str) -> str:
    n = _norm_code(code)
    return hashlib.sha256(n.encode("utf-8")).hexdigest()[:16] if n else ""


def _anchor_code(c: dict) -> str:
    """후보의 근거 코드 줄: 위험 지점(sink) / 템플릿 매칭 줄 / 상태 근거. 인가 후보는 진입점 단위라 비워 둔다."""
    if c.get("type") == "AUTHZ":
        return ""
    for ev in c.get("evidence") or []:
        if ev.get("code") and not str(ev.get("code")).lstrip().startswith(("#", "//")):
            return ev["code"]
    return ""


def fingerprint(c: dict) -> dict:
    ent = c.get("entry") or {}
    facts = c.get("facts") or {}
    fn = _FN_LINE.sub("", c.get("fn") or "")
    route = f"{ent.get('method') or ''} {ent.get('path') or ''}".strip()
    rule = facts.get("rule") or facts.get("secret_field") or ""
    h = _code_hash(_anchor_code(c))
    base = (c.get("type"), c.get("cat"), rule, c.get("repo"))
    return {"k1": base + (c.get("file"), fn, route, h), "k2": base + (fn, route, h), "k3": base + (c.get("file"), fn, route)}


_UNEXPOSED = ("NO_CALLER", "INTERNAL_ENTRY", "INTERNAL", "NOT_ROUTED")
_EXPOSED = ("EXTERNAL", "DIRECT_FILE")


def _exposure(c: dict) -> str:
    return (c.get("facts") or {}).get("verdict") or (c.get("entry") or {}).get("exposure") or ""


def _auth(c: dict) -> str:
    return (c.get("entry") or {}).get("auth") or (c.get("facts") or {}).get("auth") or ""


def boundary_change(b: dict, c: dict) -> str:
    """코드는 그대로인데 경계가 바뀐 경우의 이유 (없으면 빈 문자열). 위험 지점은 안 건드리고 라우트를 새로 달거나 인증을 떼는 변경이
    '동일'로 묻히지 않게 한다 (Shellphish DiffGuy 의 경계 diff: 변경으로 새로 도달 가능해진 지점)."""
    eb, ec = _exposure(b), _exposure(c)
    if eb in _UNEXPOSED and ec in _EXPOSED:
        return f"코드는 같지만 외부에서 도달 가능해짐 ({eb} → {ec})"
    ab, ac = _auth(b), _auth(c)
    if ab in ("REQUIRED", "LIKELY") and ac == "PUBLIC":
        return f"코드는 같지만 인증이 없어짐 ({ab} → {ac})"
    return ""


def compare(base: list[dict], cur: list[dict]) -> dict:
    """반환: {"status": {현재 key: same|changed|new}, "matched": {현재 key: 이전 key}, "gone": [이전 항목], "stats": {...}}"""
    fps_b = [fingerprint(c) for c in base]
    fps_c = [fingerprint(c) for c in cur]
    used = [False] * len(base)
    status, matched, reason = {}, {}, {}
    for tier, label in (("k1", "same"), ("k2", "same"), ("k3", "changed")):
        idx = defaultdict(list)
        for i, f in enumerate(fps_b):
            if not used[i]:
                idx[f[tier]].append(i)
        for j, c in enumerate(cur):
            if c["key"] in status:
                continue
            lst = idx.get(fps_c[j][tier])
            while lst and used[lst[0]]:
                lst.pop(0)
            if lst:
                i = lst.pop(0)
                used[i] = True
                status[c["key"]] = label
                matched[c["key"]] = base[i].get("key")
                if label == "same":
                    why = boundary_change(base[i], c)
                    if why:
                        status[c["key"]] = "changed"
                        reason[c["key"]] = why
    for c in cur:
        status.setdefault(c["key"], "new")
    gone = [b for i, b in enumerate(base) if not used[i]]
    stats = {"new": sum(1 for v in status.values() if v == "new"), "changed": sum(1 for v in status.values() if v == "changed"),
             "same": sum(1 for v in status.values() if v == "same"), "gone": len(gone), "base_total": len(base), "total": len(cur),
             "boundary": len(reason)}
    return {"status": status, "matched": matched, "gone": gone, "stats": stats, "reason": reason}


def wanted(st: str, mode: str) -> bool:
    """mode: new(신규+변경, 기본) | new_only | changed | same | all"""
    if mode in ("", "all"):
        return True
    if mode == "new":
        return st in ("new", "changed")
    if mode == "new_only":
        return st == "new"
    return st == mode


def load_candidates(path: Path) -> list[dict]:
    """분석 출력 폴더(candidates.json 이 있는 곳) 또는 candidates.json 파일"""
    p = path / "candidates.json" if path.is_dir() else path
    return json.loads(p.read_text(encoding="utf-8"))


def write_delta(base_dir: Path, new_dir: Path, out: Path, mode: str = "new") -> dict:
    """CLI: 두 분석 결과 폴더를 비교해 신규만 내보낸다 → out/ (new_candidates.json, new.csv, new.sarif, delta.json)"""
    import csv
    base = load_candidates(base_dir)
    cur = load_candidates(new_dir)
    res = compare(base, cur)
    sel = [c for c in cur if wanted(res["status"][c["key"]], mode)]
    out.mkdir(parents=True, exist_ok=True)
    rows = [{**c, "delta": res["status"][c["key"]], "matched_base_key": res["matched"].get(c["key"]),
             **({"delta_reason": res["reason"][c["key"]]} if c["key"] in res["reason"] else {})} for c in sel]
    (out / "new_candidates.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1), encoding="utf-8")
    (out / "gone_candidates.json").write_text(json.dumps(res["gone"], ensure_ascii=False, indent=1), encoding="utf-8")
    cols = ["delta", "key", "type", "category", "priority", "title", "repo", "file", "line", "function", "method", "path",
            "auth", "exposure", "flags", "code"]
    with open(out / "new.csv", "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for c in rows:
            en = c.get("entry") or {}
            w.writerow([c["delta"], c["key"], c["type"], c["cat"], c.get("priority"), c.get("title"), c.get("repo"), c.get("file"),
                        c.get("line"), c.get("fn"), en.get("method") or "", en.get("path") or "",
                        en.get("auth") or (c.get("facts") or {}).get("auth") or "",
                        en.get("exposure") or (c.get("facts") or {}).get("verdict") or "",
                        " | ".join(c.get("flags") or []), _anchor_code(c)])
    # SARIF: 신규 후보 + 그 후보가 가리키는 취약점(findings) 만
    fpath = (new_dir if new_dir.is_dir() else new_dir.parent) / "findings.json"
    if fpath.exists():
        from .code.sarif import write_sarif
        findings = json.loads(fpath.read_text(encoding="utf-8"))
        fidx = sorted({c["finding_idx"] for c in sel if c.get("finding_idx") is not None})
        remap = {i: n for n, i in enumerate(fidx)}
        fs = [findings[i] for i in fidx if i < len(findings)]
        cs2 = [{**c, "finding_idx": remap.get(c.get("finding_idx"))} if c.get("finding_idx") is not None else c for c in sel]
        write_sarif(out / "new.sarif", fs, cs2)
    summary = {**res["stats"], "mode": mode, "exported": len(sel), "base": str(base_dir), "current": str(new_dir)}
    (out / "delta.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return summary
