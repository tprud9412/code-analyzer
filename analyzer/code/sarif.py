"""SARIF 2.1.0 내보내기 (OASIS 표준 + GitHub code scanning 호환).

- rules: 규칙 id / 설명 / CWE 태그 / security-severity(0~10) / precision
- results: 위치, 경로(codeFlows: 외부 입력 → … → 위험 지점), relatedLocations(진입점·라우트·sanitizer)
- partialFingerprints: primaryLocationLineHash(GitHub) + taintPath/v1(우리 중복 제거·기준선용)
- suppressions: sanitizer 처리됨 / AI 합의 오탐 / 사람이 오탐 판정
- properties: x-exposure(외부 노출·라우트), x-auth(인증), x-llm(이중 검증 합의), x-dast(DAST 요청 템플릿)
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from ..common import write_json

CWE = {"SQLI": 89, "NOSQLI": 943, "GRAPHQL": 943, "CMDI": 78, "PATH": 22, "LFI": 98, "SSRF": 918, "XSS": 79, "SSTI": 1336, "XXE": 611,
       "DESER": 502, "CODE": 94, "LDAP": 90, "XPATH": 643, "PROTO": 1321, "REDIRECT": 601, "HEADER": 113, "JNDI": 917,
       "REFLECT": 470, "AUTHZ": 285, "IDOR": 639, "MASS_ASSIGN": 915, "AUTH": 287, "CONFIG": 16, "DOS": 400, "RACE": 362, "ABUSE": 799, "PAY": 345, "CONTRACT": 284, "LLM": 1426, "GUARD": 693, "MOBILE": 919,
       "STATE": 841, "STATE_SKIP": 841, "STATE_FLOW": 841, "CLIENT_STATE": 602, "CRYPTO": 327, "TRUST": 501}
SEV_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# 도달 판정 → 점수 보정 / precision
VERDICT_ADJ = {"EXTERNAL": 0.5, "FRONTEND_CALLED": 0.3, "DIRECT_FILE": 0.5, "EXPOSURE_UNKNOWN": 0.0, "INTERNAL_ENTRY": -1.5,
               "NO_CALLER": -2.5, "LIMIT": -1.5, "CLIENT_SIDE": -1.0, "CONFIG": -0.5, "SANITIZED": -4.0}
PRECISION = {"EXTERNAL": "high", "FRONTEND_CALLED": "high", "DIRECT_FILE": "high", "EXPOSURE_UNKNOWN": "medium",
             "INTERNAL_ENTRY": "medium", "NO_CALLER": "low", "LIMIT": "low", "CLIENT_SIDE": "medium", "CONFIG": "medium",
             "SANITIZED": "low"}


def _loc(repo: str, file: str, line: int, msg: str = "", code: str = "") -> dict:
    loc = {"physicalLocation": {"artifactLocation": {"uri": f"{repo}/{file}".replace("\\", "/"), "uriBaseId": "SRCROOT"},
                                "region": {"startLine": max(1, int(line or 1))}}}
    if code:
        loc["physicalLocation"]["region"]["snippet"] = {"text": code[:300]}
    if msg:
        loc["message"] = {"text": msg[:500]}
    return loc


def _line_hash(code: str, n: int = 1) -> str:
    norm = re.sub(r"\s+", "", code or "")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16] + f":{n}"


def _rule(rid: str, cat: str, sev: str, desc: str, prec: str, cwe: int | None = None) -> dict:
    cwe = cwe or CWE.get(cat)
    tags = ["security", cat.lower()] + ([f"external/cwe/cwe-{cwe:03d}"] if cwe else [])
    return {"id": rid, "name": re.sub(r"[^A-Za-z0-9]", "", rid.title()) or rid,
            "shortDescription": {"text": desc[:200] or cat},
            "fullDescription": {"text": desc[:1000] or cat},
            "help": {"text": f"{cat} ({'CWE-' + str(cwe) if cwe else ''}): 외부 입력이 검증 없이 이 지점에 도달하는지 확인하세요.",
                     "markdown": f"**{cat}**{' ([CWE-%d](https://cwe.mitre.org/data/definitions/%d.html))' % (cwe, cwe) if cwe else ''}: "
                                 "외부 입력이 검증 없이 이 지점에 도달하는지 확인하세요."},
            "defaultConfiguration": {"level": LEVEL.get(sev, "warning")},
            "properties": {"security-severity": f"{SEV_SCORE.get(sev, 5.5):.1f}", "precision": prec, "tags": tags[:20]}}


def build_sarif(findings: list[dict], candidates: list[dict] | None = None, verdicts: dict | None = None,
                tool_version: str = "1.0", root: str = "") -> dict:
    verdicts = verdicts or {}
    rules: dict[str, dict] = {}
    results = []
    cand_by_idx = {c["finding_idx"]: c for c in candidates or [] if c.get("finding_idx") is not None}
    for fi, f in enumerate(findings):
        s = f["sink"]
        rid = s.get("rule") or s["cat"].lower()
        prec = PRECISION.get(f["verdict"], "medium")
        if rid not in rules:
            rules[rid] = _rule(rid, s["cat"], s.get("sev", "medium"), f.get("category") or s.get("detail", ""), prec)
        score = min(10.0, max(0.1, SEV_SCORE.get(s.get("sev", "medium"), 5.5) + VERDICT_ADJ.get(f["verdict"], 0) +
                              (0.3 if f.get("source_confirmed") else 0) + (0.4 if f.get("auth") == "PUBLIC" else 0)))
        level = "error" if score >= 7 else "warning" if score >= 4 else "note"
        steps = (f.get("paths") or [{}])[0].get("steps", [])
        # 경로: 추적은 sink → 진입점 순서 → SARIF 는 source → sink 순서
        tf = []
        for st in reversed(steps):
            if not st.get("file"):
                if st.get("kind") == "internet":
                    continue
                continue
            kinds = {"sink": ["taint", "sink"], "entry": ["entry"], "route": ["route"], "sanitizer": ["sanitizer"],
                     "frontend": ["call"], "stop": ["unknown"]}.get(st.get("kind"), ["call"])
            msg = " / ".join(x for x in [st.get("label", ""), st.get("detail", ""), st.get("flow", "")] if x)
            tf.append({"location": _loc(st.get("repo", s["repo"]), st["file"], st.get("line") or 1, msg, st.get("code", "")),
                       "kinds": kinds, "importance": "essential" if st.get("kind") in ("sink", "entry") else "important"})
        entry = next((st for st in steps if st.get("kind") == "entry"), None)
        route = next((st for st in steps if st.get("kind") == "route"), None)
        related = []
        for i, st in enumerate([x for x in (entry, route) if x and x.get("file")], 1):
            related.append({"id": i, **_loc(st.get("repo", s["repo"]), st["file"], st.get("line") or 1, st.get("label", ""))})
        c = cand_by_idx.get(fi)
        v = (verdicts.get(c["key"]) or {}).get("current") if c else None
        sup = []
        if f["verdict"] == "SANITIZED":
            sup.append({"kind": "external", "status": "underReview", "justification": "정적 분석: sanitizer/검증을 거침"})
        if v and v.get("verdict") == "FALSE_POSITIVE":
            sup.append({"kind": "external", "status": "accepted",
                        "justification": f"{'AI 이중 검증 합의' if v.get('source') == 'llm-consensus' else v.get('source', '')}: {(v.get('reason') or '')[:300]}"})
        path_sig = "|".join(f"{st.get('repo')}/{st.get('file')}:{st.get('kind')}" for st in steps if st.get("kind") != "made")      # 덧붙인 설명이다. 같은 결과의 지문은 그대로 둔다
        props = {
            "x-verdict": f["verdict"], "x-category": f.get("category"), "x-confidence": f.get("confidence"),
            "x-source-confirmed": bool(f.get("source_confirmed")),
            "x-exposure": {"verdict": f["verdict"], "entry": entry.get("label") if entry else None,
                           "route": route.get("label") if route else None},
            "x-auth": {"status": f.get("auth"), "label": f.get("auth_label")},
        }
        if c:
            props["x-candidate-key"] = c["key"]
            if c.get("request_template"):
                props["x-dast"] = {"request_template": c["request_template"][:2000],
                                   "inputs": [i.get("name") for i in (c.get("facts", {}).get("inputs") or [])][:20]}
        if v:
            props["x-llm"] = {"verdict": v.get("verdict"), "source": v.get("source"), "by": v.get("by"),
                              "consensus": v.get("consensus"), "confidence": v.get("confidence")}
        res = {"ruleId": rid, "level": level, "rank": round(score * 10, 1),
               "message": {"text": f"[{s['cat']}] {f.get('fn_label', '')}: {s.get('detail', '')}"[:1000] +
                                   (f" — 진입점 {entry.get('label')}" if entry else "")},
               "locations": [_loc(s["repo"], s["file"], s["line"], "", s.get("code", ""))],
               "partialFingerprints": {"primaryLocationLineHash": _line_hash(s.get("code", "")),
                                       "taintPath/v1": hashlib.sha256(f"{rid}|{path_sig}".encode()).hexdigest()[:32]},
               "properties": props}
        if tf:
            res["codeFlows"] = [{"threadFlows": [{"locations": tf[:1000]}]}]
        if related:
            res["relatedLocations"] = related
        if sup:
            res["suppressions"] = sup
        results.append(res)
    # 템플릿/설정/로직 후보 (경로 없음)
    for c in candidates or []:
        if c.get("type") == "INJECTION":
            continue
        own = c["type"] in ("PAY", "LLM", "CONTRACT", "GUARD", "MOBILE") and (c.get("facts") or {}).get("rule")          # 세부 규칙마다 다른 결함이다
        rid = f"{c['type'].lower()}/{own or c['cat'].lower()}"
        sev = {"P1": "high", "P2": "medium", "P3": "low"}.get(c.get("priority"), "medium")
        if c.get("facts", {}).get("baseline"):
            continue          # 근거 없는 기본 점검 후보는 SARIF 에 넣지 않음 (노이즈)
        if rid not in rules:
            rules[rid] = _rule(rid, c["cat"], sev, c.get("title", ""), "low" if c["type"] in ("AUTHZ", "RACE", "STATE_FLOW") else "medium", c.get("cwe"))
        v = (verdicts.get(c["key"]) or {}).get("current")
        res = {"ruleId": rid, "level": LEVEL.get(sev, "warning"), "rank": {"P1": 80.0, "P2": 55.0, "P3": 30.0}.get(c.get("priority"), 50.0),
               "message": {"text": (c.get("title", "") + " — " + "; ".join(c.get("flags", [])[:3]))[:1000]},
               "locations": [_loc(c["repo"], c["file"], c.get("line") or 1)],
               "partialFingerprints": {"primaryLocationLineHash": _line_hash(c.get("title", "")),
                                       "candidate/v1": c["key"]},
               "properties": {"x-candidate-key": c["key"], "x-type": c["type"], "x-priority": c.get("priority"),
                              **({"x-dast": {"request_template": c["request_template"][:2000]}} if c.get("request_template") else {}),
                              **({"x-llm": {"verdict": v.get("verdict"), "source": v.get("source"),
                                            "consensus": v.get("consensus")}} if v else {})}}
        rel = [_loc(e.get("repo", c["repo"]), e["file"], e.get("line") or 1, e.get("detail", ""))
               for e in (c.get("evidence") or [])[:20] if e.get("file")]
        if rel:
            res["relatedLocations"] = [{"id": i, **x} for i, x in enumerate(rel, 1)]
        if v and v.get("verdict") == "FALSE_POSITIVE":
            res["suppressions"] = [{"kind": "external", "status": "accepted", "justification": (v.get("reason") or "")[:300]}]
        results.append(res)
    rule_list = list(rules.values())
    idx = {r["id"]: i for i, r in enumerate(rule_list)}
    for r in results:
        r["ruleIndex"] = idx[r["ruleId"]]
    results.sort(key=lambda r: -r["rank"])
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "code-path-analyzer", "version": tool_version,
                                          "informationUri": "https://github.com/tprud9412/code-analyzer", "rules": rule_list}},
                      "originalUriBaseIds": {"SRCROOT": {"uri": (Path(root).as_uri() + "/") if root else "file:///"}},
                      "automationDetails": {"id": "code-path-analyzer/full"},
                      "results": results[:25000]}]}


def write_sarif(path: Path, findings, candidates=None, verdicts=None, root: str = "") -> int:
    doc = build_sarif(findings, candidates, verdicts, root=root)
    write_json(path, doc)
    return len(doc["runs"][0]["results"])
