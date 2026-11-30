"""분석 결과를 JSON + 단일 HTML 뷰어로 출력."""
from __future__ import annotations

import base64
import csv
import gzip
import json
import os
from collections import defaultdict
from pathlib import Path

from ..common import dumps_bytes, write_json
from .graph import Graph

VIEWER_DIR = Path(__file__).resolve().parent.parent / "viewer"
CONTEXT = 7
MAX_FINDINGS_IN_HTML = 3000
MAX_EXPLORER_NODES = 25000


class SnippetStore:
    def __init__(self, root: Path):
        self.root = root
        self.files: dict[str, list[str] | None] = {}
        self.out: dict[str, dict[int, str]] = defaultdict(dict)

    def lines(self, repo: str, file: str) -> list[str] | None:
        key = f"{repo}/{file}"
        if key not in self.files:
            p = self.root / repo / file
            try:
                self.files[key] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self.files[key] = None
        return self.files[key]

    def add(self, repo: str, file: str, line: int, find: str = "") -> int:
        ls = self.lines(repo, file)
        if not ls:
            return line
        if (not line or line <= 0) and find:
            for i, l in enumerate(ls, 1):
                if find in l:
                    line = i
                    break
        line = line or 1
        key = f"{repo}/{file}"
        for n in range(max(1, line - CONTEXT), min(len(ls), line + CONTEXT) + 1):
            self.out[key][n] = ls[n - 1][:400]
        return line


def _step_nodes(findings: list[dict]) -> set[str]:
    out = set()
    for f in findings:
        for p in f["paths"]:
            for s in p["steps"]:
                if s.get("fid"):
                    out.add(s["fid"])
    return out


def write_findings(findings: list[dict], out_dir: Path) -> None:
    """findings.json / findings.csv — trace 직후 한 번(뒤 단계에서 멈춰도 결과가 남도록), 보고서 끝에서 다시 쓴다"""
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(out_dir / "findings.json", findings)
    with open(out_dir / "findings.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["score", "verdict", "category", "severity", "confidence", "source_confirmed", "auth",
                    "sanitized_paths", "repo", "file", "line", "function", "code", "entry", "route"])
        for f in findings:
            p = f["paths"][0]
            entry = next((s for s in p["steps"] if s["kind"] == "entry"), {})
            route = next((s for s in p["steps"] if s["kind"] == "route"), {})
            w.writerow([f["score"], f["verdict"], f["category"], f["sink"]["sev"], f["confidence"],
                        f["source_confirmed"], f.get("auth", ""), f.get("sanitized_paths", 0),
                        f["sink"]["repo"], f["sink"]["file"], f["sink"]["line"],
                        f["fn_label"], f["sink"]["code"], entry.get("label", ""), route.get("label", "")])


def write_dropped(g, out_dir: Path) -> None:
    """후보에서 빠진 항목(단계·사유·위치) → dropped.jsonl. 다시 찾아보기(AI 재검토/완화 재추적)의 입력."""
    rows = getattr(g, "dropped", None) or []
    with open(out_dir / "dropped.jsonl", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    if rows:
        cnt = defaultdict(int)
        for r in rows:
            cnt[(r["stage"], r["reason"])] += 1
        print(f"[dropped] 후보에서 빠진 항목 {len(rows):,}건 → {out_dir / 'dropped.jsonl'}")
        for (st, rs), n in sorted(cnt.items(), key=lambda x: -x[1])[:6]:
            print(f"[dropped]   {st}: {rs} — {n:,}건")


def build_report(g: Graph, findings: list[dict], out_dir: Path, root: Path, inventory: dict) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    snip = SnippetStore(root)
    shown = findings[:MAX_FINDINGS_IN_HTML]
    for f in shown:
        for p in f["paths"]:
            for s in p["steps"]:
                if s.get("repo") and s.get("file"):
                    find = ""
                    if s["kind"] == "route":
                        find = s["label"].split(" ", 1)[-1].split(",")[0].replace("**", "").rstrip("/") or ""
                    s["line"] = snip.add(s["repo"], s["file"], s.get("line") or 0, find)
                for ev in s.get("auth_evidence") or []:
                    if ev.get("repo") and ev.get("file"):
                        ev["line"] = snip.add(ev["repo"], ev["file"], ev.get("line") or 0,
                                              ev.get("code", "")[:40] if not ev.get("line") else "")
        for pr in f.get("pruned", []):
            fn = g.funcs.get(pr["fid"])
            if fn:
                snip.add(fn["repo"], pr["file"], pr["line"])
                pr["repo"] = fn["repo"]

    # ---------------- 서비스 맵
    repos = sorted(set(g.aliases) | set(inventory))
    svc_nodes = []
    fcount = defaultdict(lambda: defaultdict(int))
    for f in findings:
        fcount[f["sink"]["repo"]][f["verdict"]] += 1
    ecount = defaultdict(int)
    for e in g.entries.values():
        ecount[e["repo"]] += 1
    for r in repos:
        inv = inventory.get(r, {})
        svc_nodes.append({"id": r, "role": inv.get("role", ""), "lang": inv.get("primary_language", ""),
                          "system": (g.systems.get("by_repo") or {}).get(r, ""),
                          "frameworks": inv.get("frameworks", []), "aliases": sorted(g.aliases.get(r, [])),
                          "entries": ecount[r], "findings": dict(fcount[r])})
    agg: dict[tuple, dict] = {}
    for e in g.edges:
        if e["type"] not in ("http", "event"):
            continue
        sr, dr = g.funcs[e["src"]]["repo"], g.funcs[e["dst"]]["repo"]
        k = (sr, dr, e["type"])
        a = agg.setdefault(k, {"src": sr, "dst": dr, "type": e["type"], "count": 0, "samples": []})
        a["count"] += 1
        if len(a["samples"]) < 8:
            a["samples"].append({"file": e["file"], "line": e["line"], "code": e["code"], "reason": e["reason"],
                                 "confidence": e["confidence"], "repo": sr,
                                 "target": g.entries.get(e["dst"], {}).get("path", "")})
    external_kinds = ("nginx", "k8s-ingress", "kong", "k8s-service-LoadBalancer", "k8s-service-NodePort")
    for r in g.edge_routes:
        for tr in g._route_target_repos(r):
            src = "__internet__" if r["kind"] in external_kinds and tr == r["repo"] else r["repo"]
            k = (src, tr, "route")
            a = agg.setdefault(k, {"src": src, "dst": tr, "type": "route", "count": 0, "samples": []})
            a["count"] += 1
            if len(a["samples"]) < 8:
                a["samples"].append({"file": r["file"], "line": 0, "code": f"{r['kind']}: {r['path']} → {r['target']}",
                                     "reason": r.get("filters", ""), "confidence": "high", "repo": r["repo"]})
            if r["kind"] in external_kinds and src != "__internet__":
                k2 = ("__internet__", r["repo"], "route")
                a2 = agg.setdefault(k2, {"src": "__internet__", "dst": r["repo"], "type": "route", "count": 0,
                                         "samples": []})
                a2["count"] += 1
    svc_edges = [a for a in agg.values() if a["src"] != a["dst"]]

    # ---------------- 탐색용 서브그래프 (경로상 함수 + 1-hop 이웃)
    core = _step_nodes(shown)
    nodes = set(core)
    for fid in list(core):
        for e in g.fwd.get(fid, [])[:40] + g.rev.get(fid, [])[:40]:
            nodes.add(e["src"])
            nodes.add(e["dst"])
        if len(nodes) > MAX_EXPLORER_NODES:
            break
    ex_nodes = []
    sinks_by = defaultdict(list)
    for s in g.sinks:
        sinks_by[s["fid"]].append(s)
    for fid in nodes:
        fn = g.funcs.get(fid)
        if not fn:
            continue
        ex_nodes.append({"id": fid, "repo": fn["repo"], "file": fn["file"], "line": fn["line"], "name": fn["name"],
                         "cls": fn["cls"], "kind": fn["kind"], "params": fn["params"][:10], "lang": fn["lang"],
                         "entry": g.entries.get(fid), "exposure": g.exposure.get(fid, {}).get("status"),
                         "auth": g.auth.get(fid),
                         "sinks": [{"cat": s["cat"], "line": s["line"], "detail": s["detail"]} for s in sinks_by.get(fid, [])]})
    ex_edges = [{"src": e["src"], "dst": e["dst"], "type": e["type"], "confidence": e.get("confidence"),
                 "reason": e.get("reason"), "file": e.get("file"), "line": e.get("line"), "code": e.get("code"),
                 "repo": e.get("repo")}
                for e in g.edges if e["src"] in nodes and e["dst"] in nodes]

    stats = {
        "repos": len(repos), "functions": len(g.funcs), "calls": len(g.calls), "edges": len(g.edges),
        "entries": len(g.entries), "sinks": len(g.sinks), "findings": len(findings),
        "http_edges": sum(1 for e in g.edges if e["type"] == "http"), "unresolved": len(g.unresolved),
        "exposure": {}, "verdicts": {},
    }
    for v in g.exposure.values():
        stats["exposure"][v["status"]] = stats["exposure"].get(v["status"], 0) + 1
    for f in findings:
        stats["verdicts"][f["verdict"]] = stats["verdicts"].get(f["verdict"], 0) + 1

    entries_list = []
    for fid, e in g.entries.items():
        ex = g.exposure.get(fid, {})
        m = (ex.get("matches") or [{}])[0]
        au = g.auth.get(fid, {})
        entries_list.append({**e, "exposure": ex.get("status"), "auth": au.get("sub") or au.get("status", "UNKNOWN"),
                             "auth_detail": (au.get("decisive") or {}).get("detail", ""),
                             "route": f"{m['route']['kind']} {m['route']['path']} ({m['route']['repo']})" if m else ""})
    stats["auth"] = {}
    for e in entries_list:
        stats["auth"][e["auth"]] = stats["auth"].get(e["auth"], 0) + 1
    wrappers = getattr(g, "wrappers", [])

    # ---------------- 검토 대상 (주입 + 템플릿 + 로직) / 사각지대 / AI 내보내기
    from .candidates import blind_spots, build_candidates, write_ai_export
    cands = build_candidates(g, findings, ckpt_dir=out_dir)
    blind = blind_spots(g, findings)
    write_json(out_dir / "candidates.json", cands)
    try:
        from .sarif import write_sarif
        n_sarif = write_sarif(out_dir / "results.sarif", findings, cands, root=str(root))
        print(f"[sarif] SARIF 2.1.0 → {out_dir / 'results.sarif'} (결과 {n_sarif:,}건)")
    except Exception as e:  # noqa: BLE001
        print(f"[sarif] 생성 실패: {e}")
    try:
        from .dast import write_dast
        ds = write_dast(out_dir, g, findings, cands)
        write_dast(out_dir, g, findings, cands, ("P1", "P2", "P3"), "dast_targets_all.json")
        print(f"[dast] DAST 입력 → {out_dir / 'dast_targets.json'} (대상 {ds['targets']}건, 전수 점검용 dast_targets_all.json)")
    except Exception as e:  # noqa: BLE001
        print(f"[dast] 생성 실패: {e}")
    write_json(out_dir / "blindspots.json", blind)
    with open(out_dir / "candidates.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["priority", "score", "type", "category", "title", "repo", "file", "line", "function", "method", "path",
                    "exposure", "auth", "flags", "key"])
        for c in cands:
            en = c.get("entry") or {}
            w.writerow([c["priority"], c["score"], c["type"], c["cat"], c["title"], c["repo"], c["file"], c["line"], c["fn"],
                        en.get("method", ""), en.get("path", ""), en.get("exposure", ""), en.get("auth", ""),
                        " / ".join(c.get("flags", [])), c["key"]])
    write_ai_export(g, cands, blind, out_dir)
    stats["candidates"] = len(cands)
    stats["candidate_types"] = {}
    for c in cands:
        stats["candidate_types"][c["type"]] = stats["candidate_types"].get(c["type"], 0) + 1
    stats["blind"] = blind["summary"]

    data = {"stats": stats, "findings": shown, "snippets": {k: sorted(v.items()) for k, v in snip.out.items()},
            "services": {"nodes": svc_nodes, "edges": svc_edges, "systems": g.systems,
                         "unmatched": g.unmatched_routes[:2000]},
            "explorer": {"nodes": ex_nodes, "edges": ex_edges},
            "entries": entries_list[:20000], "unresolved": g.unresolved[:3000], "wrappers": wrappers[:500],
            "coverage": getattr(g, "coverage", None),
            "candidates": cands[:20000], "blind": {k: v for k, v in blind.items() if k != "unresolved_sample"}}
    if getattr(g, "coverage", None):
        from . import coverage as cov_mod
        cov_mod.write(g.coverage, out_dir)
        stats["resolve_rate"] = g.coverage["total"]["rate"]

    # ---------------- 파일 출력
    (out_dir / "summary.json").write_text(json.dumps(stats, ensure_ascii=False), encoding="utf-8")
    write_findings(findings, out_dir)
    write_dropped(g, out_dir)
    with open(out_dir / "entries.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "method", "path", "framework", "exposure", "auth", "auth_evidence", "route", "file", "line",
                    "confidence", "note"])
        for e in entries_list:
            w.writerow([e["repo"], e["method"], e["path"], e["framework"], e["exposure"], e["auth"], e["auth_detail"],
                        e["route"], e["file"], e["line"], e["confidence"], e["note"]])
    with open(out_dir / "systems.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["system", "repo", "role", "gateway", "note"])
        for s in g.systems.get("list", []):
            for r in s["repos"]:
                w.writerow([s["name"], r, inventory.get(r, {}).get("role", ""), r in s["gateways"], ""])
        for x in g.systems.get("isolated", []):
            w.writerow(["독립", x["repo"], x["role"], False, x["note"]])
    with open(out_dir / "unmatched_routes.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["repo", "file", "kind", "path", "target", "host", "reason", "suggest", "aliases_yml"])
        for u in g.unmatched_routes:
            w.writerow([u["repo"], u["file"], u["kind"], u["path"], u["target"], u["host"], u["reason"],
                        " ".join(u["suggest"]), f"{u['host']}: <레포 이름>"])
    stats["systems"] = len(g.systems.get("list", []))
    stats["isolated"] = len(g.systems.get("isolated", []))
    stats["unmatched_routes"] = len(g.unmatched_routes)
    with open(out_dir / "wrapper_candidates.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["function", "category", "callers", "repo", "file", "line", "sink_code", "rule_yaml"])
        for x in wrappers:
            w.writerow([x["label"], x["cat"], x["callers"], x["repo"], x["file"], x["line"], x["sink_code"], x["yaml"]])
    with open(out_dir / "unresolved_calls.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["caller", "name", "recv", "line", "code", "reason"])
        for u in g.unresolved:
            w.writerow([u["caller"], u["name"], u["recv"], u["line"], u["code"], u["reason"]])

    tpl = (VIEWER_DIR / "dashboard.html").read_text(encoding="utf-8")
    vendor = "\n".join((VIEWER_DIR / "vendor" / n).read_text(encoding="utf-8")
                       for n in ("cytoscape.min.js", "dagre.min.js", "cytoscape-dagre.js"))
    raw = dumps_bytes(data)
    # 데이터를 먼저 넣으면 vendor 코드 안의 우연한 문자열과 충돌할 수 있으므로 자리표시자를 분리해서 치환
    head, tail = tpl.split("__STATIC_DATA__", 1)
    head = head.replace("/*__VENDOR__*/", vendor.replace("</script", "<\\/script"))
    if os.environ.get("CA_REPORT_COMPRESS", "1") != "0":
        # 큰 JSON 을 gzip+base64 로 내장 (보통 1/8~1/10 크기) → 브라우저가 열 때 DecompressionStream 으로 풀어 사용
        payload = base64.b64encode(gzip.compress(raw, compresslevel=3))
        mark = '<script id="static-data" type="application/json">'
        assert head.endswith(mark)
        head = head[:-len(mark)] + '<script id="static-data" type="application/json" data-enc="gzip-b64">'
    else:
        payload = raw.replace(b"</", b"<\\/")
    out = out_dir / "report.html"
    with open(out, "wb") as fh:
        fh.write(head.encode("utf-8"))
        fh.write(payload)
        fh.write(tail.encode("utf-8"))
    print(f"[report] {out}  ({out.stat().st_size / 1e6:.1f} MB, 데이터 원본 {len(raw) / 1e6:.1f} MB, 취약점 {len(shown)}건 표시)")
    return out
