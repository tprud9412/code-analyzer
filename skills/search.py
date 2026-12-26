"""스킬 모음집 검색.

  python skills/search.py ipv6 우회                 # 낱말 검색 (여러 낱말은 모두 점수에 더함)
  python skills/search.py --cat SSRF                # 분석기 분류(cat)로
  python skills/search.py --rule go-http-get        # 분석기 규칙 id 로
  python skills/search.py --cwe 918                 # CWE 번호로
  python skills/search.py --id ssrf.ip-encoding     # 섹션 본문 출력
  python skills/search.py --candidates out/candidates.json   # 후보마다 볼 섹션을 붙여서 출력 (JSON)
  옵션: --show (찾은 섹션 본문까지 출력) · --top N (기본 8) · --json

색인(index.json)의 역색인만 읽으므로 섹션이 늘어도 검색 시간은 거의 같다. 본문은 필요한 섹션만 원본 파일에서 읽는다.
"""
from __future__ import annotations

import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import skilllib as L  # noqa: E402


def by_query(idx: dict, words: list) -> list:
    score: dict = {}
    inv = idx["inv"]["token"]
    for w in words:
        for t in L.tokens(w):
            hits = dict(inv.get(t, {}))
            if not hits and len(t) >= 3:                 # 정확히 같은 낱말이 없으면 앞부분 일치
                for k, v in inv.items():
                    if k.startswith(t):
                        for sid, n in v.items():
                            hits[sid] = max(hits.get(sid, 0), n)
            for sid, n in hits.items():
                score[sid] = score.get(sid, 0) + n
    return sorted(score, key=lambda s: (-score[s], s))


def by_key(idx: dict, kind: str, key: str) -> list:
    inv = idx["inv"][kind]
    if kind == "rule":                                   # 규칙은 접두어로도 적는다 (java-xxe- 처럼)
        out = {}
        for k, v in inv.items():
            if key == k or (k.endswith("-") and key.startswith(k)):
                out.update(v)
        return sorted(out)
    return sorted(inv.get(key.upper() if kind == "cat" else key.replace("CWE-", ""), {}))


def for_rule(idx: dict, c: dict) -> list:
    """그 규칙을 콕 집어 다루는 섹션 하나 (없으면 빈 목록)"""
    return by_key(idx, "rule", f"{(c.get('cat') or c.get('type') or '').lower()}/{(c.get('facts') or {}).get('rule')}")[:1]


def for_candidate(idx: dict, c: dict) -> list:
    """후보 하나에 맞는 섹션: 규칙 id 가 맞는 섹션을 먼저, 그다음 분류(cat)가 맞는 섹션."""
    rule = (c.get("facts") or {}).get("rule") or ""
    cat = c.get("cat") or c.get("type") or ""
    out = (by_key(idx, "rule", f"{cat.lower()}/{rule}") or by_key(idx, "rule", rule)) if rule else []          # pay/price 와 contract/price 는 다른 규칙이다
    for sid in by_key(idx, "cat", cat) + (by_key(idx, "cat", c.get("type") or "") if c.get("type") != cat else []):
        if sid not in out:
            out.append(sid)
    if (c.get("entry") or {}).get("framework") in ("mcp", "llm-tool") and "agent.tool-arg-sink" in idx["sections"] and cat not in ("AUTHZ", "LLM"):
        out = [x for x in out if x != "agent.tool-arg-sink"]
        out.insert(min(1, len(out)), "agent.tool-arg-sink")          # 도구의 인자는 모델이 채운다: 누가 그 값을 정하는지부터 본다
    return out


def main() -> int:
    a = sys.argv[1:]
    if not a or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    idx = L.load()
    show, as_json, top = "--show" in a, "--json" in a, 8
    if "--top" in a:
        top = int(a[a.index("--top") + 1])
    opt = {k: a[a.index(k) + 1] for k in ("--cat", "--rule", "--cwe", "--id", "--candidates") if k in a and a.index(k) + 1 < len(a)}
    skip = set(opt.values()) | {str(top)}
    words = [x for x in a if not x.startswith("--") and x not in skip]
    if "--candidates" in opt:
        cands = json.loads(io.open(opt["--candidates"], encoding="utf-8").read())
        rows = [{"key": c.get("key"), "type": c.get("type"), "cat": c.get("cat"), "file": c.get("file"), "line": c.get("line"),
                 "rule": (c.get("facts") or {}).get("rule"), "skills": for_candidate(idx, c)[:top]} for c in cands]
        print(json.dumps(rows, ensure_ascii=False, indent=1))
        return 0
    if "--id" in opt:
        if opt["--id"] not in idx["sections"]:
            print("없는 섹션:", opt["--id"])
            return 1
        print(L.section_text(idx, opt["--id"]))
        return 0
    if "--cat" in opt:
        ids = by_key(idx, "cat", opt["--cat"])
    elif "--rule" in opt:
        ids = by_key(idx, "rule", opt["--rule"])
    elif "--cwe" in opt:
        ids = by_key(idx, "cwe", opt["--cwe"])
    else:
        ids = by_query(idx, words)
    ids = ids[:top]
    if as_json:
        print(json.dumps([{"id": s, **idx["sections"][s]} for s in ids], ensure_ascii=False, indent=1))
        return 0
    if not ids:
        print("찾은 섹션 없음")
        return 1
    for s in ids:
        sec = idx["sections"][s]
        if show:
            print(L.section_text(idx, s), "\n")
        else:
            print(f"{s:34} {sec['title']}  ({sec['file']}:{sec['line']})")
    return 0


if __name__ == "__main__":
    for _st in (sys.stdout, sys.stderr):                   # 콘솔이 cp949 여도 깨지지 않게
        if hasattr(_st, "reconfigure"):
            _st.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
