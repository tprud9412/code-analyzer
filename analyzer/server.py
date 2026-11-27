"""로컬 전용 웹 대시보드.

- 127.0.0.1 에만 바인딩하고, 실행 시 출력되는 토큰 URL 로 들어와야 쿠키가 발급된다.
- Host 헤더를 검사해서 DNS rebinding 으로 다른 사이트가 접근하는 것을 막는다.
- 분석 결과(콜 그래프 전체)를 메모리에 올려두고 검색/그래프/역추적을 API 로 제공한다.
- 표준 라이브러리만 사용 (추가 설치 없음).
"""
from __future__ import annotations

import io
import json
import os
import re
import secrets
import string
import sys
import threading
import time
import traceback
import webbrowser
from collections import deque
from datetime import datetime
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .code import sinks as S
from .code.graph import Graph, extract_all
from .code.report import SnippetStore, build_report
from .code.trace import Tracer, trace_all
from .repos import find_repos
from . import inventory as inv_mod

VIEWER = Path(__file__).resolve().parent / "viewer"
RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


# =========================================================================== 상태

class Tee(io.TextIOBase):
    def __init__(self, orig, sink: list):
        self.orig, self.sink = orig, sink

    def write(self, s):
        if s:
            self.sink.append(s)
            try:
                self.orig.write(s)
            except Exception:  # noqa: BLE001
                pass
        return len(s)

    def flush(self):
        try:
            self.orig.flush()
        except Exception:  # noqa: BLE001
            pass


class State:
    def __init__(self, out: Path, workers: int):
        self.out = out
        self.workers = workers
        self.lock = threading.Lock()
        self.job = None          # {"kind","status","log":[...],"started","run_id","error"}
        self.run_id = None
        self.root: Path | None = None
        self.g: Graph | None = None
        self.findings: list[dict] = []
        self.tracer: Tracer | None = None
        self.sinks_by_fid: dict[str, list[dict]] = {}
        self.fn_index: list[tuple[str, str]] = []
        self.files: list[tuple[str, str]] = []
        self.files_set: set = set()
        self.stats: dict = {}

    # ------------------------------------------------------------------ jobs
    def start_job(self, kind: str, fn, *args) -> dict:
        with self.lock:
            if self.job and self.job["status"] == "running":
                raise RuntimeError("이미 작업이 실행 중입니다")
            self.job = {"kind": kind, "status": "running", "log": [], "started": time.time(), "error": ""}
        threading.Thread(target=self._run_job, args=(fn, args), daemon=True).start()
        return self.job

    def _run_job(self, fn, args):
        job = self.job
        old = sys.stdout
        sys.stdout = Tee(old, job["log"])
        try:
            fn(*args)
            job["status"] = "done"
        except SystemExit as e:
            job["status"], job["error"] = "failed", str(e)
            print(f"\n[오류] {e}")
        except Exception as e:  # noqa: BLE001
            job["status"], job["error"] = "failed", str(e)
            print("\n[오류] " + traceback.format_exc())
        finally:
            sys.stdout = old
            job["finished"] = time.time()

    # ------------------------------------------------------------------ build
    def _build_graph(self, root: Path, run_dir: Path, only: str | None) -> tuple[Graph, dict]:
        S.load_custom_rules(RULES_DIR)
        if not root.is_dir():
            raise SystemExit(f"폴더가 없습니다: {root}")
        repos = find_repos(root)
        if only:
            rx = re.compile(only)
            repos = [r for r in repos if rx.search(r.relative_to(root).as_posix())]
        if not repos or repos == [root]:
            raise SystemExit(f"분석할 레포를 찾지 못했습니다: {root} (레포들이 들어 있는 상위 폴더를 지정하세요)")
        print(f"[analyze] 대상 {root} / 레포 {len(repos)}개")
        inv_mod.run_inventory(root, run_dir, self.workers)
        inventory = {r["repo"]: r for r in json.loads((run_dir / "inventory.json").read_text(encoding="utf-8"))}
        caches = extract_all(root, repos, self.out / "cache", self.workers)
        from .code.run import alias_files
        g = Graph(root, inventory, alias_files(root))
        g.load(caches)
        g.build()
        return g, inventory

    def analyze(self, root: Path, name: str, only: str | None):
        run_id = datetime.now().strftime("%Y%m%d-%H%M%S") + ("-" + re.sub(r"[^\w\-]", "_", name)[:40] if name else "")
        run_dir = self.out / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "run.json").write_text(json.dumps({"root": str(root), "only": only, "name": name,
                                                      "created": time.time()}, ensure_ascii=False), encoding="utf-8")
        g, inventory = self._build_graph(root, run_dir, only)
        findings = trace_all(g)
        print("[report] 정적 리포트(report.html) 생성 중...")
        build_report(g, findings, run_dir, root, inventory)
        self._activate(run_id, root, g, findings)
        print(f"\n[완료] 분석 '{run_id}' 이(가) 대시보드에 로드됨")

    def load(self, run_id: str):
        run_dir = self.out / "runs" / run_id
        meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        root = Path(meta["root"])
        print(f"[load] {run_id} 불러오는 중 (원본 폴더 {root})")
        g, _ = self._build_graph(root, run_dir, meta.get("only"))
        fpath = run_dir / "findings.json"
        findings = json.loads(fpath.read_text(encoding="utf-8")) if fpath.exists() else trace_all(g)
        self._activate(run_id, root, g, findings)
        print(f"\n[완료] '{run_id}' 로드됨")

    def _activate(self, run_id, root, g: Graph, findings):
        from .code import coverage as cov_mod
        from .code.trace import wrapper_candidates
        if not getattr(g, "coverage", None):
            g.coverage = cov_mod.compute(g, findings)
        if not hasattr(g, "wrappers"):
            g.wrappers = wrapper_candidates(g, findings)
        sbf: dict[str, list[dict]] = {}
        for s in g.sinks:
            sbf.setdefault(s["fid"], []).append(s)
        idx = []
        for fid, fn in g.funcs.items():
            label = (fn["cls"] + "." if fn["cls"] else "") + fn["name"]
            idx.append(((label + " " + fn["repo"] + "/" + fn["file"]).lower(), fid))
        files = sorted({(fn["repo"], fn["file"]) for fn in g.funcs.values()} |
                       {(m["repo"], m["file"]) for m in g.mybatis} |
                       {(r["repo"], r["file"]) for r in g.edge_routes})
        for i, f in enumerate(findings):
            f["_idx"] = i
        stats = {"functions": len(g.funcs), "edges": len(g.edges), "entries": len(g.entries),
                 "sinks": len(g.sinks), "findings": len(findings), "repos": len(g.aliases),
                 "http_edges": sum(1 for e in g.edges if e["type"] == "http"), "files": len(files),
                 "resolve_rate": g.coverage["total"]["rate"],
                 "systems": len(g.systems.get("list", [])), "isolated": len(g.systems.get("isolated", [])),
                 "unmatched_routes": len(g.unmatched_routes),
                 "verdicts": {}, "exposure": {}}
        for f in findings:
            stats["verdicts"][f["verdict"]] = stats["verdicts"].get(f["verdict"], 0) + 1
        for v in g.exposure.values():
            stats["exposure"][v["status"]] = stats["exposure"].get(v["status"], 0) + 1
        with self.lock:
            self.run_id, self.root, self.g, self.findings = run_id, root, g, findings
            self.tracer = Tracer(g)
            self.sinks_by_fid, self.fn_index, self.files, self.stats = sbf, idx, files, stats
            self.files_set = set(files)

    # ------------------------------------------------------------------ helpers
    def fn_label(self, fid: str) -> str:
        fn = self.g.funcs.get(fid) if self.g else None
        if not fn:
            return fid
        return (fn["cls"] + "." if fn["cls"] else "") + fn["name"]

    def node_info(self, fid: str) -> dict | None:
        g = self.g
        fn = g.funcs.get(fid)
        if not fn:
            return None
        ex = g.exposure.get(fid)
        return {"id": fid, "label": self.fn_label(fid), "repo": fn["repo"], "file": fn["file"], "line": fn["line"],
                "end_line": fn["end_line"], "kind": fn["kind"], "lang": fn["lang"], "params": fn["params"],
                "entry": g.entries.get(fid), "exposure": ex["status"] if ex else None, "auth": g.auth.get(fid),
                "sinks": [{"cat": s["cat"], "line": s["line"], "detail": s["detail"]} for s in self.sinks_by_fid.get(fid, [])],
                "callers": len(g.rev.get(fid, [])), "callees": len(g.fwd.get(fid, []))}

    @staticmethod
    def edge_info(e: dict) -> dict:
        return {"src": e["src"], "dst": e["dst"], "type": e["type"], "confidence": e.get("confidence"),
                "reason": e.get("reason"), "file": e.get("file"), "line": e.get("line"), "code": e.get("code"),
                "repo": e.get("repo")}

    def with_snippets(self, finding: dict) -> dict:
        snip = SnippetStore(self.root)
        for p in finding["paths"]:
            for s in p["steps"]:
                if s.get("repo") and s.get("file"):
                    find = s["label"].split(" ", 1)[-1].split(",")[0].replace("**", "").rstrip("/") \
                        if s["kind"] == "route" else ""
                    s["line"] = snip.add(s["repo"], s["file"], s.get("line") or 0, find)
                for ev in s.get("auth_evidence") or []:
                    if ev.get("repo") and ev.get("file"):
                        ev["line"] = snip.add(ev["repo"], ev["file"], ev.get("line") or 0,
                                              ev.get("code", "")[:40] if not ev.get("line") else "")
        for pr in finding.get("pruned", []):
            fn = self.g.funcs.get(pr["fid"])
            if fn:
                pr["repo"] = fn["repo"]
                snip.add(fn["repo"], pr["file"], pr["line"])
        return {**finding, "snippets": {k: sorted(v.items()) for k, v in snip.out.items()}}


# =========================================================================== API

def _ls(path: str) -> dict:
    if not path:
        if os.name == "nt":
            drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
            return {"path": "", "parent": None, "dirs": [{"name": d, "path": d, "repo": ""} for d in drives]}
        path = str(Path.home())   # macOS/Linux: 홈 폴더부터
    p = Path(path).expanduser()
    if not p.is_dir():
        raise ValueError(f"폴더가 아닙니다: {p}")
    dirs = []
    try:
        for d in sorted(p.iterdir(), key=lambda x: x.name.lower()):
            if d.is_dir() and not d.name.startswith((".", "$")):
                kind = "git" if (d / ".git").exists() else ""
                dirs.append({"name": d.name, "path": str(d), "repo": kind})
    except PermissionError:
        pass
    parent = str(p.parent) if p.parent != p else ""
    return {"path": str(p), "parent": parent, "dirs": dirs[:2000]}


class Handler(BaseHTTPRequestHandler):
    server_version = "CPA/1"
    state: State = None
    token: str = ""
    allowed_hosts: set = set()

    def log_message(self, fmt, *args):
        pass

    # ---------------------------------------------------------- 공통
    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _err(self, msg, code=400):
        self._json({"error": msg}, code)

    def _authorized(self, q) -> bool:
        if self.headers.get("Host", "") not in self.allowed_hosts:
            return False
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if "cpa_token" in c and secrets.compare_digest(c["cpa_token"].value, self.token):
            return True
        return False

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1_000_000:
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return {}

    # ---------------------------------------------------------- GET
    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if self.headers.get("Host", "") not in self.allowed_hosts:
            return self._send(403, b"forbidden host", "text/plain")
        if "t" in q:
            if secrets.compare_digest(q["t"], self.token):
                return self._send(302, b"", "text/plain", {
                    "Location": "/", "Set-Cookie": f"cpa_token={self.token}; HttpOnly; SameSite=Strict; Path=/"})
            return self._send(403, b"invalid token", "text/plain")
        if not self._authorized(q):
            return self._send(403, "접근 토큰이 없습니다. 서버 콘솔에 출력된 URL로 접속하세요.".encode(), "text/plain; charset=utf-8")
        try:
            self._route_get(u.path, q)
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            self._err(str(e), 500)

    def _route_get(self, path: str, q: dict):
        st = self.state
        if path == "/":
            html = (VIEWER / "dashboard.html").read_text(encoding="utf-8")
            vendor = "\n".join((VIEWER / "vendor" / n).read_text(encoding="utf-8")
                               for n in ("cytoscape.min.js", "dagre.min.js", "cytoscape-dagre.js"))
            html = html.replace("/*__VENDOR__*/", vendor.replace("</script", "<\\/script")).replace("__STATIC_DATA__", "")
            return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
        m = re.match(r"^/runs/([\w\-]+)/(report\.html|findings\.csv|entries\.csv|unresolved_calls\.csv|inventory\.csv)$", path)
        if m:
            f = st.out / "runs" / m.group(1) / m.group(2)
            if not f.exists():
                return self._err("파일 없음", 404)
            ctype = "text/html; charset=utf-8" if f.suffix == ".html" else "text/csv; charset=utf-8"
            return self._send(200, f.read_bytes(), ctype)
        if path == "/api/status":
            job = st.job
            off = int(q.get("log_offset", 0))
            jl = None
            if job:
                log = "".join(job["log"])
                jl = {"kind": job["kind"], "status": job["status"], "error": job["error"],
                      "log": log[off:], "log_len": len(log), "started": job["started"]}
            return self._json({"run_id": st.run_id, "root": str(st.root) if st.root else None, "stats": st.stats,
                               "job": jl, "out": str(st.out.resolve())})
        if path == "/api/ls":
            return self._json(_ls(q.get("path", "")))
        if path == "/api/scan":
            root = Path(q.get("path", ""))
            if not root.is_dir():
                return self._err("폴더가 아닙니다")
            repos = find_repos(root, with_kind=True)
            kinds = {}
            for _, k in repos:
                kinds[k] = kinds.get(k, 0) + 1
            return self._json({"count": len(repos), "kinds": kinds,
                               "repos": [{"path": p.relative_to(root).as_posix() if p != root else ".", "kind": k}
                                         for p, k in repos[:500]]})
        if path == "/api/runs":
            runs = []
            rd = st.out / "runs"
            if rd.exists():
                for d in sorted(rd.iterdir(), reverse=True):
                    if not (d / "run.json").exists():
                        continue
                    meta = json.loads((d / "run.json").read_text(encoding="utf-8"))
                    summ = json.loads((d / "summary.json").read_text(encoding="utf-8")) if (d / "summary.json").exists() else None
                    runs.append({"id": d.name, **meta, "summary": summ, "has_report": (d / "report.html").exists()})
            return self._json(runs)
        if st.g is None:
            return self._err("로드된 분석이 없습니다. 먼저 분석을 실행하거나 불러오세요.", 409)
        g = st.g
        if path == "/api/findings":
            fl = st.findings
            qq, v, c, r, cf, au = (q.get(k, "") for k in ("q", "verdict", "cat", "repo", "conf", "auth"))
            res = [f for f in fl if (not v or f["verdict"] == v) and (not c or f["sink"]["cat"] == c)
                   and (not r or f["sink"]["repo"] == r) and (not au or f.get("auth") == au)
                   and (not cf or (f["confidence"] == "high" if cf == "high" else f["confidence"] != "low"))
                   and (not qq or qq.lower() in (f["fn_label"] + " " + f["sink"]["file"] + " " + f["sink"]["code"]
                                                 + " " + f["sink"]["repo"]).lower())]
            off, lim = int(q.get("offset", 0)), min(int(q.get("limit", 300)), 2000)
            facets = {"verdict": sorted({f["verdict"] for f in fl}), "cat": sorted({f["sink"]["cat"] for f in fl}),
                      "repo": sorted({f["sink"]["repo"] for f in fl})}
            return self._json({"total": len(res), "facets": facets, "items": [
                {"idx": f["_idx"], "verdict": f["verdict"], "cat": f["sink"]["cat"], "sev": f["sink"]["sev"],
                 "confidence": f["confidence"], "source": f["source_confirmed"], "score": f["score"],
                 "auth": f.get("auth"), "sanitized": f.get("sanitized_paths", 0),
                 "fn": f["fn_label"], "repo": f["sink"]["repo"], "file": f["sink"]["file"], "line": f["sink"]["line"],
                 "code": f["sink"]["code"]} for f in res[off:off + lim]]})
        m = re.match(r"^/api/findings/(\d+)$", path)
        if m:
            i = int(m.group(1))
            if i >= len(st.findings):
                return self._err("없음", 404)
            return self._json(st.with_snippets(json.loads(json.dumps(st.findings[i]))))
        if path == "/api/search":
            return self._json(self._search(q.get("q", ""), q.get("type", "all"), int(q.get("limit", 60))))
        if path == "/api/node":
            fid = q.get("id", "")
            info = st.node_info(fid)
            if not info:
                return self._err("함수 없음", 404)
            info["callers_list"] = [{**st.edge_info(e), "label": st.fn_label(e["src"])} for e in g.rev.get(fid, [])[:200]]
            info["callees_list"] = [{**st.edge_info(e), "label": st.fn_label(e["dst"])} for e in g.fwd.get(fid, [])[:200]]
            ex = g.exposure.get(fid)
            if ex:
                info["routes"] = [{"kind": m_["route"]["kind"], "path": m_["route"]["path"], "repo": m_["route"]["repo"],
                                   "file": m_["route"]["file"], "target": m_["route"]["target"],
                                   "prefix": m_["backend_prefix"], "transform": m_["transform"], "via": m_["via"]}
                                  for m_ in ex["matches"]]
            return self._json(info)
        if path == "/api/neighborhood":
            return self._json(self._neighborhood(q.get("id", ""), int(q.get("up", 1)), int(q.get("down", 1)),
                                                 int(q.get("limit", 120))))
        if path == "/api/source":
            return self._json(self._source(q.get("repo", ""), q.get("file", ""), int(q.get("line", 1) or 1)))
        if path == "/api/services":
            return self._json(self._services())
        if path == "/api/entries":
            qq, x, au = q.get("q", "").lower(), q.get("exposure", ""), q.get("auth", "")
            rows = []
            for fid, e in g.entries.items():
                exs = g.exposure.get(fid, {})
                a = g.auth.get(fid) or {"status": "UNKNOWN"}
                if x and exs.get("status") != x:
                    continue
                if au and a["status"] != au:
                    continue
                if qq and qq not in (e["repo"] + " " + e["path"] + " " + e["file"]).lower():
                    continue
                mm = (exs.get("matches") or [None])[0]
                rows.append({**e, "label": st.fn_label(fid), "exposure": exs.get("status"), "auth": a["status"],
                             "auth_detail": (a.get("decisive") or {}).get("detail", ""),
                             "route": f"{mm['route']['kind']} {mm['route']['path']} ({mm['route']['repo']})" if mm else ""})
            rows.sort(key=lambda r: (r["repo"], r["path"]))
            return self._json({"total": len(rows), "items": rows[:3000],
                               "facets": sorted({v["status"] for v in g.exposure.values()})})
        if path == "/api/unresolved":
            return self._json(g.unresolved[:3000])
        if path == "/api/wrappers":
            return self._json(getattr(g, "wrappers", [])[:500])
        if path == "/api/coverage":
            return self._json(getattr(g, "coverage", None) or {})
        return self._err("not found", 404)

    # ---------------------------------------------------------- POST
    def do_POST(self):
        u = urlparse(self.path)
        if not self._authorized({}) or self.headers.get("X-CPA") != "1":
            return self._send(403, b"forbidden", "text/plain")
        st = self.state
        b = self._body()
        try:
            if u.path == "/api/analyze":
                root = Path(b.get("root", "")).expanduser()
                if not root.is_dir():
                    return self._err(f"폴더가 없습니다: {root}")
                st.start_job("analyze", st.analyze, root.resolve(), b.get("name", ""), b.get("only") or None)
                return self._json({"ok": True})
            if u.path == "/api/load":
                rid = b.get("id", "")
                if not re.match(r"^[\w\-]+$", rid) or not (st.out / "runs" / rid / "run.json").exists():
                    return self._err("분석 결과 없음", 404)
                st.start_job("load", st.load, rid)
                return self._json({"ok": True})
            if u.path == "/api/trace":
                if st.g is None:
                    return self._err("로드된 분석이 없습니다", 409)
                r = st.tracer.trace_location(b.get("repo", ""), b.get("file", ""), int(b.get("line", 0)))
                if r is None:
                    return self._json({"result": None, "message": "추적 결과 없음: 함수 밖이거나, 이 줄에 외부 값이 흘러드는 인자가 없음"})
                return self._json({"result": st.with_snippets(r)})
        except RuntimeError as e:
            return self._err(str(e), 409)
        return self._err("not found", 404)

    # ---------------------------------------------------------- 구현
    def _search(self, q: str, typ: str, limit: int) -> dict:
        st, g = self.state, self.state.g
        ql = q.strip().lower()
        out = {"functions": [], "routes": [], "files": [], "code": []}
        if len(ql) < 2:
            return out
        if typ in ("all", "function"):
            hits = [fid for key, fid in st.fn_index if ql in key and g.funcs[fid]["kind"] != "file"]
            hits.sort(key=lambda f: (not st.fn_label(f).lower().endswith(ql), len(st.fn_label(f))))
            out["functions"] = [st.node_info(f) for f in hits[:limit]]
        if typ in ("all", "route"):
            for fid, e in g.entries.items():
                if ql in e["path"].lower() or ql in (e["method"] + " " + e["path"]).lower():
                    out["routes"].append({**e, "label": st.fn_label(fid),
                                          "exposure": g.exposure.get(fid, {}).get("status")})
                    if len(out["routes"]) >= limit:
                        break
            for r in g.edge_routes:
                if ql in (r.get("path") or "").lower() or ql in (r.get("target") or "").lower():
                    out["routes"].append({"fid": None, "repo": r["repo"], "file": r["file"], "line": 0,
                                          "method": r["kind"], "path": r["path"], "label": "→ " + r["target"],
                                          "framework": r["kind"], "exposure": "ROUTE"})
                    if len(out["routes"]) >= limit * 2:
                        break
        if typ in ("all", "file"):
            out["files"] = [{"repo": r, "file": f} for r, f in st.files if ql in (r + "/" + f).lower()][:limit]
        if typ in ("all", "code"):
            t0 = time.time()
            for repo, f in st.files:
                if time.time() - t0 > 4 or len(out["code"]) >= limit:
                    break
                try:
                    with open(st.root / repo / f, encoding="utf-8", errors="replace") as fh:
                        for n, line in enumerate(fh, 1):
                            if ql in line.lower():
                                out["code"].append({"repo": repo, "file": f, "line": n, "code": line.strip()[:240]})
                                if len(out["code"]) >= limit:
                                    break
                except OSError:
                    continue
        return out

    def _neighborhood(self, fid: str, up: int, down: int, limit: int) -> dict:
        st, g = self.state, self.state.g
        if fid not in g.funcs:
            return {"nodes": [], "edges": []}
        nodes, edges = {fid}, {}
        for direction, depth in (("up", up), ("down", down)):
            frontier = deque([(fid, 0)])
            while frontier and len(nodes) < limit:
                cur, d = frontier.popleft()
                if d >= depth:
                    continue
                lst = g.rev.get(cur, []) if direction == "up" else g.fwd.get(cur, [])
                for e in lst[:40]:
                    nxt = e["src"] if direction == "up" else e["dst"]
                    edges[(e["src"], e["dst"])] = e
                    if nxt not in nodes:
                        nodes.add(nxt)
                        frontier.append((nxt, d + 1))
                    if len(nodes) >= limit:
                        break
        out_nodes = [st.node_info(n) for n in nodes if n in g.funcs]
        extra_nodes, extra_edges = [], []
        for n in out_nodes:
            ex = g.exposure.get(n["id"])
            if ex and ex["status"] == "EXTERNAL":
                m = ex["matches"][0]
                rid = f"route:{m['route']['repo']}:{m['route']['path']}"
                extra_nodes.append({"id": rid, "label": f"{m['route']['kind']} {m['route']['path']}", "kind": "route",
                                    "repo": m["route"]["repo"], "file": m["route"]["file"], "line": 0})
                extra_edges.append({"src": rid, "dst": n["id"], "type": "route", "confidence": "high",
                                    "reason": " / ".join(x for x in (m["transform"], m["via"]) if x),
                                    "file": m["route"]["file"], "line": 0, "repo": m["route"]["repo"],
                                    "code": f"{m['route']['path']} → {m['route']['target']}"})
                extra_nodes.append({"id": "internet", "label": "외부 (Internet)", "kind": "internet"})
                extra_edges.append({"src": "internet", "dst": rid, "type": "route", "confidence": "high"})
        seen = set()
        extra_nodes = [x for x in extra_nodes if not (x["id"] in seen or seen.add(x["id"]))]
        return {"nodes": out_nodes + extra_nodes,
                "edges": [st.edge_info(e) for k, e in edges.items() if k[0] in nodes and k[1] in nodes] + extra_edges,
                "truncated": len(nodes) >= limit}

    def _source(self, repo: str, file: str, line: int) -> dict:
        st, g = self.state, self.state.g
        if (repo, file) not in st.files_set and not (st.root / repo / file).is_file():
            raise ValueError("파일 없음")
        p = (st.root / repo / file).resolve()
        if st.root.resolve() not in p.parents:
            raise ValueError("허용되지 않은 경로")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, line - 150)
        end = min(len(lines), start + 600)
        fns = [f for f in g.funcs.values() if f["repo"] == repo and f["file"] == file and f["kind"] != "file"]
        links: dict[int, list] = {}
        for f in [x for x in g.funcs.values() if x["repo"] == repo and x["file"] == file]:
            for e in g.fwd.get(f["id"], []):
                if e.get("file") == file and e.get("line"):
                    links.setdefault(e["line"], []).append({"dst": e["dst"], "label": st.fn_label(e["dst"]),
                                                            "type": e["type"], "confidence": e.get("confidence"),
                                                            "repo": g.funcs[e["dst"]]["repo"] if e["dst"] in g.funcs else ""})
        sinks = {s["line"]: s["cat"] for s in g.sinks if s["repo"] == repo and s["file"] == file}
        return {"repo": repo, "file": file, "start": start, "total": len(lines),
                "lines": lines[start - 1:end], "focus": line,
                "functions": sorted([{"id": f["id"], "label": st.fn_label(f["id"]), "line": f["line"],
                                      "end_line": f["end_line"], "entry": bool(g.entries.get(f["id"]))} for f in fns],
                                    key=lambda x: x["line"]),
                "links": links, "sinks": sinks}

    def _services(self) -> dict:
        st, g = self.state, self.state.g
        fcount: dict = {}
        for f in st.findings:
            fcount.setdefault(f["sink"]["repo"], {}).setdefault(f["verdict"], 0)
            fcount[f["sink"]["repo"]][f["verdict"]] += 1
        ecount: dict = {}
        for e in g.entries.values():
            ecount[e["repo"]] = ecount.get(e["repo"], 0) + 1
        nodes = [{"id": r, "role": g.inventory.get(r, {}).get("role", ""),
                  "system": (g.systems.get("by_repo") or {}).get(r, ""),
                  "lang": g.inventory.get(r, {}).get("primary_language", ""),
                  "frameworks": g.inventory.get(r, {}).get("frameworks", []), "aliases": sorted(g.aliases.get(r, [])),
                  "entries": ecount.get(r, 0), "findings": fcount.get(r, {})} for r in sorted(g.aliases)]
        agg: dict = {}
        for e in g.edges:
            if e["type"] not in ("http", "event"):
                continue
            sr, dr = g.funcs[e["src"]]["repo"], g.funcs[e["dst"]]["repo"]
            a = agg.setdefault((sr, dr, e["type"]), {"src": sr, "dst": dr, "type": e["type"], "count": 0, "samples": []})
            a["count"] += 1
            if len(a["samples"]) < 10:
                a["samples"].append({**st.edge_info(e), "target": g.entries.get(e["dst"], {}).get("path", ""),
                                     "src_label": st.fn_label(e["src"]), "dst_label": st.fn_label(e["dst"])})
        ext = ("nginx", "k8s-ingress", "kong", "k8s-service-LoadBalancer", "k8s-service-NodePort")
        for r in g.edge_routes:
            for tr in g._route_target_repos(r):
                src = "__internet__" if r["kind"] in ext and tr == r["repo"] else r["repo"]
                a = agg.setdefault((src, tr, "route"), {"src": src, "dst": tr, "type": "route", "count": 0, "samples": []})
                a["count"] += 1
                if len(a["samples"]) < 10:
                    a["samples"].append({"file": r["file"], "line": 0, "repo": r["repo"], "confidence": "high",
                                         "code": f"{r['kind']}: {r['path']} → {r['target']}", "reason": r.get("filters", "")})
                if r["kind"] in ext and src != "__internet__":
                    agg.setdefault(("__internet__", r["repo"], "route"),
                                   {"src": "__internet__", "dst": r["repo"], "type": "route", "count": 1, "samples": []})
        return {"nodes": nodes, "edges": [a for a in agg.values() if a["src"] != a["dst"]], "systems": g.systems,
                "unmatched": g.unmatched_routes[:2000]}


def serve(out: Path, port: int, workers: int, open_browser: bool, root: Path | None = None,
          load: str | None = None) -> None:
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    state = State(out, workers)
    Handler.state = state
    Handler.token = secrets.token_urlsafe(18)
    Handler.allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/?t={Handler.token}"
    print("=" * 70)
    print(" Code Path Analyzer 로컬 대시보드 (이 PC에서만 접속 가능)")
    print(f" 접속 URL: {url}")
    print(f" 결과 저장 위치: {out}")
    print(" 종료: Ctrl+C")
    print("=" * 70)
    if root:
        state.start_job("analyze", state.analyze, root.resolve(), "", None)
    elif load:
        state.start_job("load", state.load, load)
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n종료")
