"""로컬 전용 웹 대시보드.

- 127.0.0.1 에만 바인딩한다. 주소만으로 열리고, --token 으로 켜면 출력되는 토큰 URL 로 들어와야 쿠키가 발급된다.
- 이 PC 의 브라우저로 연 다른 사이트도 127.0.0.1 로 요청을 보낼 수 있다. Host 헤더(DNS rebinding), 보낸 곳(Sec-Fetch-Site), 바꾸는 요청의 X-CPA 헤더로 막는다.
- 분석 결과(콜 그래프 전체)를 메모리에 올려두고 검색/그래프/역추적을 API 로 제공한다.
- 표준 라이브러리만 사용 (추가 설치 없음).
"""
from __future__ import annotations

import copy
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
from socketserver import TCPServer
from urllib.parse import parse_qs, unquote, urlparse

from .code import sinks as S
from .code.candidates import outside
from .code.graph import Graph, extract_all
from .code.report import SnippetStore, build_report
from .code.trace import Tracer, trace_all
from .common import find_lines, read_source
from . import repos as R
from . import history, inventory as inv_mod, startup, webtools as WT
from .review import store as RV
from .review import sessions as AIS
from .review import llm as LLM

VIEWER = Path(__file__).resolve().parent / "viewer"
RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
MAX_BODY = 20_000_000


# =========================================================================== 상태

class Tee(io.TextIOBase):
    def __init__(self, orig, job: dict):
        self.orig, self.sink, self.job, self.owner = orig, job["log"], job, threading.get_ident()

    def write(self, s):
        # 이 프로세스 안에서 도는 분석의 중지: 작업 스레드가 다음 진행 상황을 적는 순간에 멈춘다 (중간 저장분은 남아 이어서 할 수 있다)
        if self.job.get("stop") and not self.job.get("stopping") and threading.get_ident() == self.owner:
            self.job["stopping"] = True
            raise WT.JobStopped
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
        self.candidates: list[dict] = []
        self.cand_by_key: dict[str, dict] = {}
        self.blind: dict = {}
        self.apps: list | None = None                     # 앱 점검표 (처음 볼 때 읽는다)
        self.run_dir: Path | None = None
        self.only: str | None = None
        self.aliases: str | None = None      # 지금 회차에 쓴 서비스 별칭 파일 (재분석 때 그대로 쓴다)
        self.review = None       # AI 검증 작업 (분석 작업과 별도로 동시에 돌 수 있음)
        self.review_stop = False
        self._delta_cache: dict = {}   # (기준 회차, 현재 회차) → 비교 결과

    def delta(self, base_id: str) -> dict | None:
        """이전 회차(base_id)와 지금 불러온 회차를 취약점 지문으로 비교 (analyzer/delta.py)"""
        from . import delta as DL
        ck = (base_id, self.run_id, len(self.candidates))
        if ck in self._delta_cache:
            return self._delta_cache[ck]
        base = None
        bp = (self.run_path(base_id) or self.out / "runs" / base_id) / "candidates.json"
        if bp.exists():
            base = json.loads(bp.read_text(encoding="utf-8"))
        else:
            from . import db as DBM
            d = DBM.get()
            if d is not None:
                with d.lock:
                    rows = d.con.execute("SELECT data FROM candidates WHERE run_id=?", (base_id,)).fetchall()
                base = [json.loads(r[0]) for r in rows] if rows else None
        if base is None:
            return None
        res = DL.compare(base, self.candidates)
        self._delta_cache = {ck: res}
        return res

    # ------------------------------------------------------------------ jobs
    def start_job(self, kind: str, fn, *args, **meta) -> dict:
        with self.lock:
            if self.job and self.job["status"] == "running":
                raise RuntimeError("이미 작업이 실행 중입니다")
            self.job = {"kind": kind, "status": "running", "log": [], "started": time.time(), "error": "", **meta}
        threading.Thread(target=self._run_job, args=(fn, args), daemon=True).start()
        return self.job

    def _run_job(self, fn, args):
        job = self.job
        old = sys.stdout
        sys.stdout = Tee(old, job)
        try:
            fn(*args)
            job["status"] = "done"
        except WT.JobStopped:
            job["stopping"] = True
            job["status"], job["error"] = "stopped", "사용자가 중지함"
            print("\n[중지됨]")
        except SystemExit as e:
            job["status"], job["error"] = "failed", str(e)
            print(f"\n[오류] {e}")
        except Exception as e:  # noqa: BLE001
            job["status"], job["error"] = "failed", str(e)
            print("\n[오류] " + traceback.format_exc())
        finally:
            sys.stdout = old
            job["finished"] = time.time()

    def stop_job(self) -> bool:
        with self.lock:
            job = self.job
            if not job or job["status"] != "running":
                return False
            job["stop"] = True
            p = job.get("proc")
        if p is not None:
            WT.kill_tree(p)
        return True

    # ------------------------------------------------------------------ build
    def _build_graph(self, root: Path, run_dir: Path, only: str | None) -> tuple[Graph, dict]:
        S.load_custom_rules(RULES_DIR)
        try:
            RV.apply_sanitizers()
        except Exception as e:  # noqa: BLE001
            print(f"[rules] 검증 함수 반영 실패: {e}")
        if not root.is_dir():
            raise SystemExit(f"폴더가 없습니다: {root}")
        from .code.run import pick_repos
        repos = pick_repos(root, only)
        inv_mod.run_inventory(root, run_dir, self.workers, repos)
        inventory = {r["repo"]: r for r in json.loads((run_dir / "inventory.json").read_text(encoding="utf-8"))}
        caches = extract_all(root, repos, self.out / "cache", self.workers)
        from .code import gsnap
        from .code.run import RULES_DIR as _RD, alias_files
        sig = gsnap.signature(root, only, caches, inventory, alias_files(root), _RD)
        g = gsnap.load(run_dir, sig)       # 이어서 분석 / 다시 불러오기: 같은 입력이면 그래프를 다시 만들지 않음
        if g is not None:
            return g, inventory
        g = Graph(root, inventory, alias_files(root))
        g.load(caches)
        g.build()
        gsnap.save(run_dir, sig, g)
        return g, inventory

    def run_path(self, run_id: str) -> Path | None:
        """회차의 결과 폴더: 이 대시보드의 runs/<id>, 또는 명령줄·다른 결과 폴더에서 돌린 회차 (analyzer/history.py)"""
        d = self.out / "runs" / run_id
        if (d / "run.json").exists():
            return d
        e = history.find(run_id)
        if e is None:
            flat = history.flat_run(self.out)
            e = flat if flat and flat["id"] == run_id else None
        return Path(e["out"]) if e and e["loadable"] else None

    def list_runs(self) -> list[dict]:
        """지난 분석 목록 (최근 것부터): 이 결과 폴더의 회차 + 명령줄·다른 결과 폴더에서 돌린 것"""
        runs, seen, recs = [], set(), history.entries()
        hist = {e["id"]: e for e in recs}
        rd = self.out / "runs"
        for d in rd.iterdir() if rd.exists() else ():
            if not (d / "run.json").exists():
                continue
            try:
                meta = json.loads((d / "run.json").read_text(encoding="utf-8"))
                summ = json.loads((d / "summary.json").read_text(encoding="utf-8")) if (d / "summary.json").exists() else None
            except (OSError, ValueError):      # 쓰는 중이거나 깨진 회차 하나가 목록 전체를 막지 않게
                continue
            seen.add(d.name)
            h = hist.get(d.name) or {}
            runs.append({**meta, "kind": h.get("kind") or "dashboard", "name": h.get("name") or meta.get("name") or "", "out": str(d), "state": h.get("state") or "",
                         "has_log": (history.folder() / (d.name + ".log")).exists(), "id": d.name, "summary": summ, "has_report": (d / "report.html").exists(), "has_projects": (d / "projects.csv").exists(), "resumable": summ is None,
                         "loadable": True, "created": meta.get("created") or d.stat().st_mtime})
        flat = history.flat_run(self.out)
        for e in recs + ([flat] if flat else []):
            if e["id"] in seen:
                continue
            seen.add(e["id"])
            runs.append({**{k: e.get(k) for k in ("id", "kind", "root", "only", "name", "created", "out", "state", "error", "summary", "loadable")},
                         "has_report": e["loadable"] and (Path(e["out"]) / "report.html").exists(), "resumable": False,
                         "has_log": (history.folder() / (e["id"] + ".log")).exists()})
        for r in runs:                      # 레포 하나를 골랐으면 root 는 그 상위 폴더다. 화면에는 고른 폴더를 보인다
            r["folder"] = str(Path(r["root"]) / R.one(r.get("only"))) if r.get("root") else ""
        return sorted(runs, key=lambda r: r.get("created") or 0, reverse=True)

    def unfinished_run(self, root: Path, only: str | None, run_id: str | None = None):
        """이어서 할 수 있는 미완료 분석 폴더: 지정한 run_id, 또는 같은 폴더·같은 필터로 시작했는데 보고서(summary.json)까지 끝나지 않은 최근 분석"""
        rd = self.out / "runs"
        cands = [rd / run_id] if run_id else (sorted(rd.iterdir(), reverse=True) if rd.exists() else [])
        for d in cands:
            if not (d / "run.json").exists() or (d / "summary.json").exists():   # summary.json = 보고서까지 끝남
                continue
            try:
                meta = json.loads((d / "run.json").read_text(encoding="utf-8"))
            except ValueError:
                continue
            if run_id or (Path(meta.get("root", "")).resolve() == Path(root).resolve() and (meta.get("only") or None) == (only or None)):
                return d, meta
        return None, None

    def analyze(self, root: Path, name: str, only: str | None, resume: bool = False, resume_id: str | None = None,
                aliases: str | None = None, workers: int | None = None, baseline: str | None = None, out: Path | None = None):
        """aliases·workers·baseline·out = 명령줄의 --aliases·--workers·--baseline·--out"""
        from .code import run as run_mod
        keep = self.workers, list(run_mod.ALIAS_EXTRA)
        try:
            self.workers = workers or self.workers
            self._analyze(root, name, only, resume, resume_id, aliases, out)
        finally:
            self.workers, run_mod.ALIAS_EXTRA[:] = keep
        bd = self.run_path(baseline) if baseline else None
        if bd is not None:
            from .delta import write_delta
            s = write_delta(bd, self.run_dir, self.run_dir / "delta")
            self.job["baseline"] = baseline
            print(f"[delta] {baseline} 대비 신규 {s['new']:,} · 코드 변경 {s['changed']:,} · 동일 {s['same']:,} · 해소 {s['gone']:,} → {self.run_dir / 'delta'}")

    def _analyze(self, root: Path, name: str, only: str | None, resume: bool, resume_id: str | None, aliases: str | None, out: Path | None = None):
        from .code import run as run_mod
        if not resume_id:
            root, only = R.single(root, only)           # 레포 하나를 골랐다: 상위 폴더에서 그 레포만
        run_dir, meta = self.unfinished_run(root, only, resume_id) if (resume or resume_id) else (None, None)
        if run_dir is not None:
            run_id = run_dir.name
            root, only, aliases = Path(meta["root"]), meta.get("only") or None, meta.get("aliases") or aliases
            done = 0
            ck = run_dir / "trace_ckpt.sqlite"
            if ck.exists():
                try:
                    import sqlite3
                    done = sqlite3.connect(str(ck)).execute("SELECT count(*) FROM results").fetchone()[0]
                except Exception:  # noqa: BLE001
                    pass
            print(f"[resume] 미완료 분석 '{run_id}' 을(를) 이어서 진행 (레포 캐시 재사용, 역추적 저장분 {done:,}개)")
        else:
            if resume or resume_id:
                print("[resume] 이어서 할 미완료 분석이 없어 새로 시작합니다")
            run_id = datetime.now().strftime("%Y%m%d-%H%M%S") + ("-" + re.sub(r"[^\w\-]", "_", name)[:40] if name else "")
            run_dir = out or self.out / "runs" / run_id
            run_dir.mkdir(parents=True, exist_ok=True)
            (run_dir / "run.json").write_text(json.dumps({"run_id": run_id, "root": str(root), "only": only, "name": name,
                                                          "aliases": aliases, "created": time.time()}, ensure_ascii=False), encoding="utf-8")
        if aliases:
            if not Path(aliases).is_file():
                raise SystemExit(f"서비스 별칭 파일이 없습니다: {aliases}")
            run_mod.ALIAS_EXTRA.append(Path(aliases))
        rec = history.start("dashboard", run_dir, root, only, name, run_id)      # 다른 결과 폴더로 연 대시보드에서도 보이게
        try:
            g, findings = self._analyze_into(run_dir, root, only)
        except BaseException as e:
            if rec:
                rec.finish(*(("stopped", "사용자가 중지함") if isinstance(e, WT.JobStopped) else ("failed", f"{type(e).__name__}: {e}")))
            raise
        if rec:
            rec.finish("done")
        self.run_dir, self.only, self.aliases = run_dir, only, aliases
        self._save_run_db(run_id, run_dir, g, findings)
        self._activate(run_id, root, g, findings)
        print(f"\n[완료] 분석 '{run_id}' 이(가) 대시보드에 로드됨")

    def _analyze_into(self, run_dir: Path, root: Path, only: str | None) -> tuple[Graph, list]:
        from .code.report import write_findings
        from .code.run import watched
        with watched(run_dir):
            g, inventory = self._build_graph(root, run_dir, only)
            findings = trace_all(g, ckpt_dir=run_dir)
            write_findings(findings, run_dir)   # 뒤 단계에서 멈춰도 취약점 결과는 남김
            print("[report] 정적 리포트(report.html) 생성 중...")
            build_report(g, findings, run_dir, root, inventory)
        return g, findings

    def load(self, run_id: str):
        run_dir = self.run_path(run_id)
        if run_dir is None:
            raise SystemExit(f"불러올 결과가 없습니다: {run_id}")
        meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
        root = Path(meta["root"])
        print(f"[load] {run_id} 불러오는 중 (원본 폴더 {root})")
        from .code import gsnap
        from .code.candidates import blind_spots, build_candidates
        # 끝난 분석: 그때 저장한 그래프·결과를 그대로 읽는다 (분석기 코드가 바뀌었어도 다시 분석하지 않음)
        g = gsnap.load(run_dir, None)
        if g is None:
            g, _ = self._build_graph(root, run_dir, meta.get("only"))
        fpath = run_dir / "findings.json"
        findings = json.loads(fpath.read_text(encoding="utf-8")) if fpath.exists() else trace_all(g)
        cpath = run_dir / "candidates.json"
        st = gsnap.load_state(run_dir)
        if cpath.exists() and st and st.get("entry_profiles") is not None:
            g.candidates = json.loads(cpath.read_text(encoding="utf-8"))
            for k, v in st.items():
                setattr(g, k, v)
            print(f"[load] 저장된 결과 사용: 검토 대상 {len(g.candidates):,} · 취약점 {len(findings):,} (다시 계산 안 함)")
        else:
            # 예전 분석(상태 저장 전): 진입점 프로파일을 계산 (인가 분석 저장분이 있으면 재사용)
            g.candidates = build_candidates(g, findings, ckpt_dir=run_dir)
            if not cpath.exists():
                cpath.write_text(json.dumps(g.candidates, ensure_ascii=False, indent=1), encoding="utf-8")
            g.blind_info = blind_spots(g, findings)
            gsnap.save_state(run_dir, g)
        self.run_dir, self.only, self.aliases = run_dir, meta.get("only"), meta.get("aliases")
        from . import db as DBM
        if DBM.get() and not any(r["id"] == run_id for r in DBM.get().runs()):
            self._save_run_db(run_id, run_dir, g, findings)
        self._activate(run_id, root, g, findings)
        print(f"\n[완료] '{run_id}' 로드됨")

    def _save_run_db(self, run_id, run_dir, g, findings):
        from . import db as DBM
        d = DBM.get()
        if d is None:
            return
        meta = json.loads((run_dir / "run.json").read_text(encoding="utf-8")) if (run_dir / "run.json").exists() else {}
        stats = json.loads((run_dir / "summary.json").read_text(encoding="utf-8")) if (run_dir / "summary.json").exists() else {}
        d.save_run(run_id, meta, stats, findings, getattr(g, "candidates", None) or [])
        print(f"[db] 분석 '{run_id}' 저장 → {d.path}")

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
        stats = {"functions": len(g.funcs), "edges": len(g.edges), "entries": len(g.doors()),
                 "sinks": len(g.sinks), "findings": len(findings), "repos": len(g.aliases),
                 "http_edges": sum(1 for e in g.edges if e["type"] == "http"), "files": len(files),
                 "resolve_rate": g.coverage["total"]["rate"],
                 "systems": len(g.systems.get("list", [])), "isolated": len(g.systems.get("isolated", [])),
                 "unmatched_routes": len(g.unmatched_routes),
                 "verdicts": {}, "exposure": {}}
        for f in findings:
            stats["verdicts"][f["verdict"]] = stats["verdicts"].get(f["verdict"], 0) + 1
        cands = getattr(g, "candidates", None) or []
        blind = getattr(g, "blind_info", None)
        if blind is None:
            from .code.candidates import blind_spots
            blind = blind_spots(g, findings)
        stats["candidates"] = len(cands)
        stats["candidate_types"] = {}
        for c in cands:
            stats["candidate_types"][c["type"]] = stats["candidate_types"].get(c["type"], 0) + 1
        stats["blind"] = blind["summary"]
        self.apps = self._read_apps()
        stats["apps"] = len(getattr(g, "app_surface", None) or {} if self.apps is None else self.apps)
        for v in [g.exposure[fid] for fid in g.doors() if fid in g.exposure]:
            stats["exposure"][v["status"]] = stats["exposure"].get(v["status"], 0) + 1
        with self.lock:
            self.run_id, self.root, self.g, self.findings = run_id, root, g, findings
            self.tracer = Tracer(g)
            self.sinks_by_fid, self.fn_index, self.files, self.stats = sbf, idx, files, stats
            self.files_set = set(files)
            self.code_candidates, self.blind = cands, blind
            self.key_by_finding = {c["finding_idx"]: c["key"] for c in cands
                                   if c["type"] == "INJECTION" and c.get("finding_idx") is not None}
            self._merge_ai_candidates()

    def _read_apps(self) -> list | None:
        try:
            return json.loads((self.run_dir / "app_checklist.json").read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return None

    def app_list(self) -> list:
        """앱 점검표. 분석할 때 적어 둔 것을 읽고, 예전 분석이면 한 번 만든다. AI 가 점검표를 보았으면 그 답을 붙인다"""
        from .review import sessions
        if self.apps is None:
            from . import appreview
            self.apps = appreview.build(self.g, self.code_candidates) if getattr(self.g, "app_surface", None) else []
        ai = sessions.checklist(self) if self.apps else {}
        return [{**a, "rows": [{**r, "ai": ai[r["no"]]} if r["no"] in ai else r for r in a["rows"]]} for a in self.apps]

    # ------------------------------------------------------------------ AI 작업
    # 순서: 코드로 전부 추출 → (AI) 추가 후보 찾기 → (AI) 후보 검증·정제 → (AI) 취약 sink 재검증
    def _merge_ai_candidates(self):
        """코드 후보 + AI 가 추가로 찾은 후보. 같은 key 는 코드 후보 우선."""
        code = getattr(self, "code_candidates", []) or []
        keys = {c["key"] for c in code}
        repos = {r for r, _f in self.files or ()} | set(self.g.aliases if self.g else ())
        # AI 가 찾은 후보는 결과 폴더 하나에 모이므로, 지금 불러온 소스의 것만 보인다 (다른 프로젝트 결과에 섞이지 않게)
        extra = [c for c in RV.ai_candidates() if c["key"] not in keys and c["repo"] in repos] if RV.REVIEW_DIR else []
        from .review.sessions import borrow
        for c in extra:
            b = borrow(self, c["repo"], c["file"], c["line"])
            c["access"] = b.get("access")
            if b.get("request") and not c.get("request_template"):
                c["request_template"], c["request_note"] = b["request"], b.get("request_note")
        self.candidates = code + extra
        self.cand_by_key = {c["key"]: c for c in self.candidates}
        self.stats["candidates"] = len(self.candidates)
        self.stats["ai_candidates"] = len(extra)

    def _begin(self, kind: str, total: int):
        with self.lock:
            if self.review and self.review["status"] == "running":
                raise RuntimeError("이미 AI 작업이 실행 중입니다")
            if self.g is None:
                raise RuntimeError("로드된 분석이 없습니다")
            LLM.Client()   # 설정/사용 여부 확인 (꺼져 있으면 예외)
            if not total:
                raise RuntimeError("대상이 없습니다")
            self.review_stop = False
            self.review = {"status": "running", "kind": kind, "log": [], "total": total, "done": 0, "failed": 0,
                           "found": 0, "current": "", "started": time.time(), "results": {}}
        return self.review

    def snapshot(self) -> "State":
        """지금 불러온 분석을 붙잡은 사본. AI 가 일하는 동안 다른 분석을 불러와도 코드와 후보가 바뀌지 않는다. 새 후보는 화면에 보이는 쪽에 합친다"""
        s = copy.copy(self)
        s._merge_ai_candidates = self._merge_ai_candidates
        return s

    def _ai_job(self, kind: str, title: str, items: list, name, one) -> dict:
        """AI 작업 하나: items 를 차례로 one(항목, 붙잡은 분석, 기록, 중지 확인) 에 넘긴다. 어떤 오류에도 '실행 중'으로 남지 않는다"""
        rv = self._begin(kind, len(items))
        st, stop = self.snapshot(), lambda: self.review_stop

        def log(m):
            rv["log"].append(m + "\n")

        def work():
            log(f"[{title}] {len(items)}건")
            for n, it in enumerate(items, 1):
                if stop():
                    break
                rv["current"] = name(it)
                log(f"[{n}/{rv['total']}] {name(it)}")
                try:
                    one(it, st, log, stop)
                    rv["done"] += 1
                except Exception as e:  # noqa: BLE001
                    if stop():
                        break
                    dead = getattr(e, "dead", False)
                    rv["failed"] += rv["total"] - n + 1 if dead else 1
                    log(f"  → 실패: {e if isinstance(e, (ValueError, LLM.LLMError)) else f'{type(e).__name__}: {e}'}"
                        + (f"\n[중단] 남은 {rv['total'] - n}건도 같은 이유로 실패하므로 여기서 멈춥니다" if dead and n < rv["total"] else ""))
                    if dead:
                        break
            if stop():
                log("[중지됨]")
            rv.update(status="stopped" if stop() else "done", finished=time.time(), current="")
        threading.Thread(target=work, daemon=True).start()
        return rv

    def start_review(self, keys: list[str], mode: str = "verify") -> dict:
        cons = str(LLM.load_settings().get("LLM_CONSENSUS", "true")).lower() in ("true", "1", "yes", "on")
        cands = [self.cand_by_key[k] for k in keys if k in self.cand_by_key]
        # AI 판정이 이미 있는 것을 골라 다시 검증하면 새로 묻는다 (여러 건이면 같은 질문은 전에 받은 답을 써서 비용을 아낀다)
        fresh = len(cands) == 1 and ((RV.verdicts().get(cands[0]["key"]) or {}).get("current") or {}).get("source") in ("llm", "llm-consensus")

        def one(c, st, log, stop):
            from .code.candidates import _snippets
            from .code.logic import SourceCache
            from .review.pipeline import verify_candidate
            rec = verify_candidate(st, c, _snippets(SourceCache(st.root), c), log=log, stop=stop, mode=mode, fresh=fresh)
            cs = rec.get("consensus")
            if cs:
                ko = lambda v: RV.VERDICTS.get(v, v or "답 없음")  # noqa: E731
                log(f"  {cs.get('how_label') or '두 번 따로 검증'}: 증명 담당 {ko(cs.get('a'))} / 반증 담당 {ko(cs.get('b'))}" + (f" / 세 번째 {ko(cs['judge'])}" if cs.get("judge") else ""))
            self.review["results"][c["key"]] = rec["verdict"]
            extra = (f" · 우선순위 → {rec['priority']}" if rec.get("priority") else "") + (f" · 중복: {rec['duplicate_of']}" if rec.get("duplicate_of") else "")
            sure = {"high": "높음", "medium": "중간", "low": "낮음"}.get(rec.get("confidence") or "")
            log(f"  → {RV.VERDICTS[rec['verdict']]}" + (f" (신뢰도 {sure})" if sure else "") + extra + "\n" + "\n".join("     " + x for x in (rec.get("summary") or rec["reason"]).splitlines()))
        return self._ai_job("sink" if mode == "sink" else "verify", ("위험 지점 재검증" if mode == "sink" else "후보 검증") + (" · 두 번 따로 검증하고 갈리면 합의" if cons else ""),
                            cands, lambda c: c["title"], one)

    def _repos(self, repos: list[str]) -> list[str]:
        return [r for r in repos if r in self.g.aliases] if self.g else []

    def start_discover(self, repos: list[str]) -> dict:
        def one(r, st, log, stop):
            from .review.agent import discover_repo
            res = discover_repo(st, r, log=log, stop=stop)
            self.review["found"] += len(res["found"])
            log(f"  → 새 후보 {len(res['found'])}개 (도구 {res['steps']}회)\n     {res['summary']}")
            with self.lock:
                self._merge_ai_candidates()
        return self._ai_job("discover", "추가 후보 찾기", self._repos(repos), str, one)

    def start_structure(self, repos: list[str]) -> dict:
        def one(r, st, log, stop):
            from .review.structure import structure_repo
            res = structure_repo(st, r, log=log, stop=stop)
            self.review["found"] += len(res["proposals"])
            log(f"  → 보정 제안 {len(res['proposals'])}개 (도구 {res['steps']}회)\n     " + res["note"]["summary"].replace("\n", "\n     "))
        return self._ai_job("structure", "구조 분석", self._repos(repos), str, one)

    def start_pipeline(self, repos: list[str]) -> dict:
        pl = []

        def one(r, st, log, stop):
            from .review.pipeline import Pipeline
            if not pl:              # 토큰 한도와 사용량은 작업 전체로 센다
                pl.append(Pipeline(st, log=log, stop=stop))
            res = pl[0].run_repo(r)
            kept = [x for x in res["saved"] if x["verdict"] in ("CONFIRMED", "LIKELY", "NEEDS_DYNAMIC")]
            self.review["found"] += len(kept)
            log(f"  → 저장 {len(res['saved'])}건 (취약/가능성/동적확인 {len(kept)}, 합의로 제거된 오탐 "
                f"{sum(1 for x in res['saved'] if x['verdict'] == 'FALSE_POSITIVE')}) · 토큰 {res['usage']}")
            with self.lock:
                self._merge_ai_candidates()
        return self._ai_job("pipeline", "AI 전체 분석: 오케스트레이터 → 스페셜리스트(병렬) → 이중 검증(합의) → 합산", self._repos(repos), str, one)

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

def _ls(path: str, files: str = "") -> dict:
    ext = WT.FILE_EXT.get(files, ())
    if not path:
        if os.name == "nt":
            drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
            return {"path": "", "parent": None, "files": [], "dirs": [{"name": d, "path": d, "repo": ""} for d in drives]}
        path = str(Path.home())   # macOS/Linux: 홈 폴더부터
    p = Path(path).expanduser()
    if not p.is_dir():
        raise ValueError(f"폴더가 아닙니다: {p}")
    dirs, fl = [], []
    try:
        inside = sorted(p.iterdir(), key=lambda x: x.name.lower())
    except PermissionError as e:
        raise ValueError(f"이 폴더를 볼 권한이 없습니다: {p}" + (
            " (맥: 시스템 설정 → 개인정보 보호 및 보안 → 파일 및 폴더 에서 이 명령 창 앱을 허용하세요)" if sys.platform == "darwin" else "")) from e
    for d in inside:
        try:                        # 하나를 못 봐도(맥의 데스크탑·문서 폴더 권한 등) 나머지는 보여 준다
            if d.is_dir() and not d.name.startswith((".", "$")):
                try:
                    kind = "git" if (d / ".git").exists() else ""
                except OSError:
                    kind = ""
                dirs.append({"name": d.name, "path": str(d), "repo": kind})
            elif ext and d.suffix.lower() in ext:
                fl.append({"name": d.name, "path": str(d), "size": d.stat().st_size})
        except OSError:
            continue
    parent = str(p.parent) if p.parent != p else ""
    return {"path": str(p), "parent": parent, "dirs": dirs[:2000], "files": fl[:2000]}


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
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except ConnectionError:         # 답을 받기 전에 창을 닫았다
            self.close_connection = True

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _err(self, msg, code=400):
        self._json({"error": msg}, code)

    def _authorized(self, q) -> bool:
        if self.headers.get("Host", "") not in self.allowed_hosts:
            return False
        if not self.token:              # 이 PC 에서 주소를 직접 연 것과 우리 화면이 보낸 것만
            return self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin")
        c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return self._cookie() in c and secrets.compare_digest(c[self._cookie()].value, self.token)

    def _cookie(self) -> str:       # 쿠키는 포트를 가리지 않는다: 대시보드를 둘 띄우면 서로 덮어쓰므로 이름에 포트를 넣는다
        return f"cpa_token_{self.server.server_address[1]}"

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            self.close_connection = True        # 남은 본문을 다음 요청으로 읽지 않게
            raise ValueError(f"요청이 너무 큽니다 ({n // 1_000_000}MB, 한도 {MAX_BODY // 1_000_000}MB). 나눠서 보내세요")
        try:
            b = json.loads(self.rfile.read(n) or b"{}")
        except ValueError as e:
            raise ValueError("요청 형식이 잘못됐습니다 (JSON 이 아님)") from e
        if not isinstance(b, dict):
            raise ValueError("요청 형식이 잘못됐습니다 (JSON 객체가 아님)")
        return b

    # ---------------------------------------------------------- GET
    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if self.headers.get("Host", "") not in self.allowed_hosts:
            return self._send(403, b"forbidden host", "text/plain")
        if not self.token and u.path == "/" and ("t" in q or self.headers.get("Sec-Fetch-Mode") == "navigate" and not self._authorized(q)):
            return self._send(200, b'<!doctype html><meta http-equiv="refresh" content="0;url=/">', "text/html")      # 예전 주소, 다른 화면의 링크로 연 것
        if "t" in q:
            if secrets.compare_digest(q["t"], self.token):
                return self._send(302, b"", "text/plain", {
                    "Location": "/", "Set-Cookie": f"{self._cookie()}={self.token}; HttpOnly; SameSite=Strict; Path=/"})
            return self._send(403, "주소의 접근 토큰이 맞지 않습니다. 대시보드를 다시 켰다면 명령 창에 새로 나온 주소로 여세요.".encode(), "text/plain; charset=utf-8")
        if not self._authorized(q):
            return self._send(403, "접근 토큰이 없습니다. 대시보드를 켠 명령 창에 나온 주소로 여세요.".encode(), "text/plain; charset=utf-8")
        try:
            # 회차 이름의 한글은 %XX 로 온다. 푼 뒤에 정규식([\w-]+)이 .. 과 / 를 막는다
            self._route_get(unquote(u.path) if u.path.startswith(("/runs/", "/tools/")) else u.path, q)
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
        m = re.match(r"^/runs/([\w\-]+)/(report\.html|report_data/[\w\-]+\.js|findings\.csv|entries\.csv|unresolved_calls\.csv|inventory\.csv|"
                     r"candidates\.csv|projects\.csv|results\.sarif|dast_targets\.json|app_checklist\.json|APP_CHECKLIST\.md|delta/(?:new_candidates\.json|gone_candidates\.json|delta\.json|new\.csv|new\.sarif)|"
                     r"ai/features\.json|ai/(?:candidates|entries|functions|edges|unresolved)\.jsonl|ai/blindspots\.json|ai/AI_GUIDE\.md)$", path)
        if m:
            f = (st.run_path(m.group(1)) or st.out / "runs" / m.group(1)) / m.group(2)
            if not f.exists():
                return self._err("파일 없음", 404)
            ctype = {".html": "text/html; charset=utf-8", ".csv": "text/csv; charset=utf-8", ".md": "text/markdown; charset=utf-8",
                     ".json": "application/json; charset=utf-8", ".jsonl": "application/x-ndjson; charset=utf-8",
                     ".js": "application/javascript; charset=utf-8", ".sarif": "application/sarif+json; charset=utf-8"}[f.suffix]
            extra = {"Content-Disposition": f'attachment; filename="{f.name}"'} if f.suffix in (".jsonl", ".json", ".md", ".csv", ".sarif") else None
            return self._send(200, f.read_bytes(), ctype, extra)
        m = re.match(r"^/runs/([\w\-]+)/run\.log$", path)
        if m:
            f = history.folder() / (m.group(1) + ".log")
            return self._send(200, f.read_bytes(), "text/plain; charset=utf-8") if f.exists() else self._err("파일 없음", 404)
        m = re.match(r"^/tools/([\w\-]+)/([^/\\]+)$", path)
        if m:
            if m.group(2) == "all.zip":
                data = WT.zip_all(st, m.group(1))
                return self._send(200, data, "application/zip", {"Content-Disposition": "attachment; filename=\"result.zip\""}) if data else self._err("없음", 404)
            f = WT.file_path(st, m.group(1), m.group(2))
            if f is None:
                return self._err("파일 없음", 404)
            return self._send(200, f.read_bytes(), "application/octet-stream", {"Content-Disposition": "attachment"})
        if path == "/api/tools/info":
            return self._json(WT.info(st))
        if path == "/api/tools/jobs":
            return self._json(WT.jobs(st))
        if path == "/api/tools/job":
            d = WT.detail(st, q.get("id", ""))
            return self._json(d) if d else self._err("없음", 404)
        if path == "/api/tools/preview":
            f = WT.file_path(st, q.get("id", ""), q.get("name", ""))
            return self._json(WT.preview(f)) if f else self._err("파일 없음", 404)
        if path == "/api/tools/repos":
            rid = q.get("run", "") or st.run_id or ""
            rd = st.run_path(rid) if re.fullmatch(r"[\w\-]+", rid) else None
            return self._json(WT.run_repos(rd) if rd else [])
        if path == "/api/status":
            job = st.job
            off = int(q.get("log_offset", 0))
            jl = None
            if job:
                log = "".join(job["log"])
                jl = {"kind": job["kind"], "status": job["status"], "error": job["error"],
                      "log": log[off:], "log_len": len(log), "started": job["started"], "finished": job.get("finished"),
                      "label": job.get("label"), "tool_id": job.get("tool_id"), "unpacked": bool(job.get("unpacked")), "baseline": job.get("baseline"), "stopping": bool(job.get("stop")), "warn": job.get("warn") or []}
            return self._json({"run_id": st.run_id, "root": str(st.root) if st.root else None, "stats": st.stats,
                               "job": jl, "out": str(st.out.resolve())})
        if path == "/api/ls":
            return self._json(_ls(q.get("path", ""), q.get("files", "")))
        if path == "/api/startup":
            return self._json({**startup.DEFAULTS, **startup.saved(), "file": str(startup.file()), "saved": startup.file().exists()})
        if path == "/api/settings":
            return self._json(LLM.masked())
        if path == "/api/db":
            from . import db as DBM
            d = DBM.get()
            return self._json({"path": str(d.path) if d else None, "counts": d.counts() if d else {}})
        if path == "/api/version":     # 판정/후보/보정이 바뀌었는지 (대시보드 실시간 동기화)
            try:
                ai = AIS.sync(st)               # 스킬로 분석한 새 답이 있으면 붙인다
            except Exception as e:  # noqa: BLE001 — 답 하나가 이상해도 화면 동기화는 계속
                ai = f"error {type(e).__name__}"
                print(f"[ai] 스킬 분석 결과를 붙이지 못함: {e}")
            return self._json({"v": RV.VERSION, "run_id": st.run_id, "candidates": len(st.candidates), "ai": ai})
        if path == "/api/ai/sessions":
            return self._json(AIS.listing(st))
        if path == "/api/ai/session":
            d = AIS.detail(st, q.get("id", ""))
            return self._json(d) if d else self._err("기록 없음", 404)
        if path == "/api/review/status":
            rv = st.review
            off = int(q.get("log_offset", 0))
            if not rv:
                return self._json({"review": None, "configured": LLM.configured(), "enabled": LLM.enabled()})
            log = "".join(rv["log"])
            return self._json({"configured": LLM.configured(), "enabled": LLM.enabled(), "review": {
                k: rv.get(k) for k in ("status", "kind", "total", "done", "failed", "found", "current", "started")} | {"log": log[off:], "log_len": len(log)}})
        if path == "/api/chat":
            from .review.chat import CHATS
            if q.get("list"):
                return self._json({"convs": CHATS.list()})
            conv = CHATS.find(q.get("conv", ""))
            if not conv:
                return self._json({"conv": None, "events": [], "running": False})
            since = int(q.get("since", 0))
            evs, busy = CHATS.look(conv, since)
            return self._json({"conv": conv.id, "running": busy, "total": since + len(evs), "events": evs})
        if path == "/api/review/corrections":
            return self._json(RV.corrections()[:3000])
        if path == "/api/scan":
            root = Path(q.get("path", ""))
            if not root.is_dir():
                return self._err("폴더가 아닙니다")
            repos = R.find_repos(root, with_kind=True)
            kinds = {}
            for _, k in repos:
                kinds[k] = kinds.get(k, 0) + 1
            rest = R.outside(root, [p for p, _ in repos])
            return self._json({"count": len(repos), "kinds": kinds, "outside": rest[:5], "outside_n": len(rest),
                               "repos": [{"path": p.relative_to(root).as_posix() if p != root else ".", "kind": k}
                                         for p, k in repos[:500]]})
        if path == "/api/runs":
            return self._json(st.list_runs())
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
            vds = RV.verdicts()
            kbf = getattr(st, "key_by_finding", {})

            def rv_of(i):
                cur = (vds.get(kbf.get(i, "")) or {}).get("current")
                return {"verdict": cur["verdict"], "source": cur.get("source"), "mode": cur.get("mode"),
                        "priority": cur.get("priority")} if cur else None
            rvf = q.get("review", "")
            if rvf:
                res = [f for f in res if (rvf == "none" and not rv_of(f["_idx"])) or (rvf == "any" and rv_of(f["_idx"]))
                       or (rv_of(f["_idx"]) or {}).get("verdict") == rvf]
            return self._json({"total": len(res), "facets": facets, "items": [
                {"idx": f["_idx"], "key": kbf.get(f["_idx"]), "review": rv_of(f["_idx"]),
                 "verdict": f["verdict"], "cat": f["sink"]["cat"], "sev": f["sink"]["sev"],
                 "confidence": f["confidence"], "source": f["source_confirmed"], "score": f["score"],
                 "auth": f.get("auth"), "sanitized": f.get("sanitized_paths", 0),
                 "fn": f["fn_label"], "repo": f["sink"]["repo"], "file": f["sink"]["file"], "line": f["sink"]["line"],
                 "code": f["sink"]["code"]} for f in res[off:off + lim]]})
        m = re.match(r"^/api/findings/(\d+)$", path)
        if m:
            i = int(m.group(1))
            if i >= len(st.findings):
                return self._err("없음", 404)
            out = st.with_snippets(json.loads(json.dumps(st.findings[i])))
            k = getattr(st, "key_by_finding", {}).get(i)
            vd = RV.verdicts().get(k, {}) if k else {}
            out.update({"cand_key": k, "review": vd.get("current"), "review_history": len(vd.get("history", [])),
                        "corrections": [x for x in RV.corrections() if k and x.get("from_key") == k]})
            return self._json(out)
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
        if path.startswith("/api/src/"):
            return self._src(path[len("/api/src/"):], q)
        if path == "/api/services":
            return self._json(self._services())
        if path == "/api/entries":
            qq, x, au = q.get("q", "").lower(), q.get("exposure", ""), q.get("auth", "")
            rows = []
            for fid, e in g.doors().items():
                exs = g.exposure.get(fid, {})
                a = g.auth.get(fid) or {"status": "UNKNOWN"}
                if x and exs.get("status") != x:
                    continue
                if au and (a.get("sub") or a["status"]) != au:
                    continue
                if qq and not any(qq in (x["repo"] + " " + x["path"] + " " + x["file"]).lower() for x in (e, *(e.get("alts") or ()))):
                    continue
                mm = (exs.get("matches") or [None])[0]
                rows.append({**{k: v for k, v in e.items() if k != "alts"}, "others": g.other_addresses(fid), "label": st.fn_label(fid), "exposure": exs.get("status"), "auth": a.get("sub") or a["status"],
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
        if path == "/api/candidates":
            return self._json(self._candidates(q))
        m = re.match(r"^/api/candidates/([0-9a-f]{6,40})$", path)
        if m:
            c = st.cand_by_key.get(m.group(1))
            if not c:
                return self._err("후보 없음", 404)
            from .code.candidates import _snippets
            from .code.logic import SourceCache
            vd = RV.verdicts().get(c["key"], {})
            return self._json({**c, "snippets": _snippets(SourceCache(st.root), c, ctx=8, max_blocks=14),
                               "review": vd.get("current"), "history": vd.get("history", [])[-20:],
                               "corrections": [x for x in RV.corrections() if x.get("from_key") == c["key"]],
                               "ai_dir": str((st.run_dir / "ai").resolve()) if st.run_dir else ""})
        if path == "/api/blind":
            return self._json(st.blind or {})
        if path == "/api/apps":
            return self._json(st.app_list())
        return self._err("not found", 404)

    # ---------------------------------------------------------- POST
    def do_POST(self):
        u = urlparse(self.path)
        if not self._authorized({}) or self.headers.get("X-CPA") != "1":
            return self._send(403, b"forbidden", "text/plain")
        st = self.state
        if u.path == "/api/upload":
            self.close_connection = True            # 거절할 때 남은 본문을 다음 요청으로 읽지 않게
            try:
                name = parse_qs(u.query).get("name", [""])[0]
                return self._json({"path": str(WT.save_upload(st.out, name, self.rfile, int(self.headers.get("Content-Length") or 0)))})
            except (ValueError, OSError) as e:
                return self._err(str(e), 400)
        try:
            b = self._body()
            if u.path == "/api/job/stop":
                return self._json({"ok": st.stop_job()})
            if u.path == "/api/tools/run":
                plan = WT.build(st, b.get("tool", ""), b)
                st.start_job(plan["kind"], WT.run, st, plan, label=WT.LABEL[plan["kind"]], plan_id=plan["id"])
                return self._json({"ok": True, "id": plan["id"]})
            if u.path == "/api/gitlab/test":
                url, group, token, opt = WT.gitlab_args(b)
                return self._json(WT.fetch.check(url, group, token, **opt))
            if u.path == "/api/tools/search":
                return self._json({"text": WT.search(b.get("by", ""), b.get("q", ""), b.get("top", 20), bool(b.get("show")))})
            if u.path == "/api/analyze":
                root = Path(b.get("root", "")).expanduser()
                if not root.is_dir():
                    return self._err(f"폴더가 없습니다: {root}")
                rid = b.get("resume_id") or None
                if rid and (not re.match(r"^[\w\-]+$", rid) or not (st.out / "runs" / rid / "run.json").exists()):
                    return self._err("이어서 할 분석이 없습니다", 404)
                if b.get("only"):
                    try:
                        re.compile(b["only"])
                    except re.error as e:
                        return self._err(f"레포 필터 정규식이 잘못됐습니다: {e}")
                root, only = root.resolve(), b.get("only") or None
                al, out = WT.file_arg(b.get("aliases"), "서비스 별칭 파일"), WT.place(b.get("out"), None)
                bl = b.get("baseline") or None
                bd = st.run_path(bl) if bl and re.fullmatch(r"[\w\-]+", bl) else None
                if bl and (bd is None or not (bd / "candidates.json").exists()):
                    return self._err("비교할 이전 회차의 결과가 없습니다")
                st.start_job("analyze", st.analyze, root, b.get("name", ""), only,
                             bool(b.get("resume")), rid, al or None, WT.int_arg(b.get("workers"), 0, 0, 64) or None, bl, out, label="분석")
                return self._json({"ok": True})
            if u.path == "/api/load":
                rid = b.get("id", "")
                if not re.match(r"^[\w\-]+$", rid) or st.run_path(rid) is None:
                    return self._err("분석 결과 없음", 404)
                st.start_job("load", st.load, rid, label="불러오기")
                return self._json({"ok": True})
            if u.path == "/api/startup":
                return self._json(startup.save(b))
            if u.path == "/api/settings":
                LLM.save_settings(b)
                return self._json(LLM.masked())
            if u.path == "/api/settings/test":
                try:
                    return self._json(LLM.Client(LLM.merged(b), require_enabled=False).health())
                except (ValueError, LLM.LLMError) as e:
                    return self._json({"ok": False, "steps": [{"name": "설정", "ok": False, "detail": str(e)}]})
            if u.path == "/api/review/run":
                mode = "sink" if b.get("mode") == "sink" else "verify"
                keys = b.get("keys") or []
                if b.get("filter") is not None and st.g is not None:
                    f = dict(b["filter"])
                    if mode == "sink":   # 재검증: 주입/템플릿 sink 만, 이미 검증한 것도 다시
                        f.pop("review", None)
                        f.pop("type", None)
                        keys = [c["key"] for c in self._candidates({**f, "limit": "100000"}, raw=True)
                                if c["type"] in ("INJECTION", "TEMPLATE")][:WT.int_arg(b.get("limit"), 20, 1, 2000)]
                    else:
                        keys = [c["key"] for c in self._candidates({**f, "limit": str(WT.int_arg(b.get("limit"), 20, 1, 2000))}, raw=True)]
                st.start_review(keys, mode)
                return self._json({"ok": True, "total": st.review["total"]})
            if u.path == "/api/chat":
                if st.g is None:
                    return self._err("로드된 분석이 없습니다", 409)
                from .review.chat import CHATS
                conv = CHATS.send(st.snapshot(), b.get("conv"), b.get("text", ""), b.get("context") or {})
                return self._json({"conv": conv.id, "total": len(conv.events)})
            if u.path == "/api/chat/delete":
                from .review.chat import CHATS
                CHATS.delete(b.get("conv", ""))
                return self._json({"ok": True})
            if u.path == "/api/chat/stop":
                from .review.chat import CHATS
                c = CHATS.convs.get(b.get("conv", ""))
                if c:
                    c.stop = True
                return self._json({"ok": True})
            if u.path == "/api/review/structure":
                if st.g is None:
                    return self._err("로드된 분석이 없습니다", 409)
                st.start_structure(b.get("repos") or [])
                return self._json({"ok": True, "total": st.review["total"]})
            if u.path == "/api/export/candidates":
                return self._export(b)
            if u.path == "/api/review/discover":
                if st.g is None:
                    return self._err("로드된 분석이 없습니다", 409)
                repos = b.get("repos") or []
                if not repos:
                    try:
                        rx = re.compile(b.get("repo_re") or ".")
                    except re.error as e:
                        return self._err(f"레포 필터 정규식이 잘못됐습니다: {e}")
                    blind = (st.blind or {}).get("repos", {})
                    cand_repos = [r for r in sorted(st.g.aliases) if rx.search(r) and st.g.role(r) not in ("infra",)]
                    if b.get("blind_first", True):   # 사각지대가 큰 레포 먼저
                        def weight(r):
                            x = blind.get(r, {})
                            return -(sum((x.get("unsupported") or {}).values()) + x.get("unresolved_calls", 0) + x.get("http_unlinked", 0)
                                     + sum((x.get("skipped") or {}).values()) + x.get("entries", 0))
                        cand_repos.sort(key=weight)
                    repos = cand_repos[:WT.int_arg(b.get("limit"), 5, 1, 500)]
                st.start_discover(repos)
                return self._json({"ok": True, "total": st.review["total"], "repos": repos})
            if u.path == "/api/review/pipeline":
                if st.g is None:
                    return self._err("로드된 분석이 없습니다", 409)
                repos = b.get("repos") or [r for r in sorted(st.g.aliases) if st.g.role(r) not in ("infra", "proxy")]
                st.start_pipeline(repos)
                return self._json({"ok": True, "total": st.review["total"], "repos": repos})
            if u.path == "/api/review/stop":
                st.review_stop = True
                return self._json({"ok": True})
            if u.path == "/api/review/verdict":
                rec = RV.add_verdict(b.get("key", ""), b.get("verdict", ""), b.get("reason", ""), "manual", b.get("by", "사람"))
                c0 = st.cand_by_key.get(b.get("key", ""))
                if c0 and rec["verdict"] in ("FALSE_POSITIVE", "CONFIRMED") and (b.get("reason") or "").strip():
                    try:
                        code0 = next((e.get("code", "") for e in c0.get("evidence", []) if e.get("code")), c0["title"])
                        RV.add_memory(c0["cat"], c0["repo"], code0, rec["verdict"], b.get("reason", ""), by="사람", key=c0["key"])
                    except Exception:  # noqa: BLE001
                        pass
                return self._json(rec)
            if u.path == "/api/ai/register":
                p = Path(str(b.get("path") or ""))
                if not p.is_dir() or not AIS._files(p):
                    return self._err("이 폴더에 AI 가 쓴 답(answers_*.json)이 없습니다")
                ix = AIS._load(p / "index.json") or {}
                return self._json({"id": AIS.register("features" if ix.get("kinds") else "review", ix.get("source") or "", ix.get("analysis") or "", p)})
            if u.path == "/api/review/import":
                return self._json(RV.import_jsonl(b.get("text", ""), b.get("by", "import")))
            if u.path == "/api/review/correction":
                if b.get("id"):
                    RV.set_correction_status(b["id"], b.get("status", ""))
                    return self._json({"ok": True})
                return self._json(RV.add_correction(b, by=b.get("by", "사람"), status=b.get("status", "accepted")))
            if u.path == "/api/reanalyze":
                if st.root is None:
                    return self._err("로드된 분석이 없습니다", 409)
                st.start_job("analyze", st.analyze, st.root, f"{R.one(st.only) or st.root.name} 재분석", st.only, False, None, st.aliases, label="재분석")
                return self._json({"ok": True})
            if u.path == "/api/trace":
                if st.g is None:
                    return self._err("로드된 분석이 없습니다", 409)
                if b.get("loc"):            # 명령줄 trace 와 같은 표기: 레포/경로:줄
                    m = re.match(r"\s*(.+):(\d+)\s*$", b["loc"].replace("\\", "/"))
                    repo = next((r for r in sorted(st.g.aliases, key=len, reverse=True) if m and m.group(1).startswith(r + "/")), None)
                    if repo is None:
                        return self._err("위치를 찾지 못했습니다. '레포/경로/파일:줄번호' 로 적으세요 (예: group/repo/src/A.java:120)")
                    b = {"repo": repo, "file": m.group(1)[len(repo) + 1:], "line": m.group(2)}
                r = st.tracer.trace_location(b.get("repo", ""), b.get("file", ""), int(b.get("line", 0)))
                if r is None:
                    return self._json({"result": None, "message": "추적 결과 없음: 함수 밖이거나, 이 줄에 외부 값이 흘러드는 인자가 없음"})
                return self._json({"result": st.with_snippets(r)})
        except RuntimeError as e:
            return self._err(str(e), 409)
        except (ValueError, LLM.LLMError) as e:
            return self._err(str(e), 400)
        except Exception as e:  # noqa: BLE001 — 예상 못 한 오류도 화면에 이유를 보인다
            traceback.print_exc()
            return self._err(f"서버 오류 ({type(e).__name__}): {e}", 500)
        return self._err("not found", 404)

    def _export(self, b: dict):  # noqa: C901
        """검토 대상 내보내기: keys 가 있으면 그것만, 없으면 현재 필터 전체. format = csv | json"""
        import csv as _csv
        st = self.state
        keys = b.get("keys") or []
        if keys:
            cs = [st.cand_by_key[k] for k in keys if k in st.cand_by_key]
        else:
            cs = self._candidates({**(b.get("filter") or {}), "limit": "1000000"}, raw=True)
        vds = RV.verdicts()
        flt = b.get("filter") or {}
        dres = st.delta(flt["base"]) if flt.get("base") and flt.get("base") != st.run_id else None
        rows = []
        for c in cs:
            cur = (vds.get(c["key"]) or {}).get("current") or {}
            en = outside(c)
            facts = c.get("facts") or {}
            inputs = facts.get("inputs") or []
            rows.append({
                "delta": (dres["status"].get(c["key"], "new") if dres else ""),
                "key": c["key"], "type": c["type"], "category": c["cat"], "origin": c.get("origin", "code"),
                "title": c["title"], "repo": c["repo"], "file": c["file"], "line": c["line"], "function": c.get("fn", ""),
                "method": en.get("method", ""), "path": en.get("path", ""), "external_paths": en.get("external_paths", []),
                "exposure": en.get("exposure", "") or facts.get("verdict", ""), "auth": en.get("auth", "") or facts.get("auth", ""),
                "inputs": [{"name": i.get("name"), "where": i.get("where"), "type": i.get("type", ""),
                            "id_like": i.get("id_like", False), "state_like": i.get("state_like", False)} for i in inputs],
                "extra_fields": facts.get("not_sent_by_frontend") or [], "sensitive_fields": facts.get("sensitive") or [],
                "flags": c.get("flags", []), "questions": c.get("questions", []),
                "request_template": c.get("request_template", ""),
                "evidence": [{"kind": e.get("kind"), "detail": e.get("detail"), "repo": e.get("repo"), "file": e.get("file"),
                              "line": e.get("line"), "code": e.get("code")} for e in c.get("evidence", [])[:20]],
                "review_verdict": cur.get("verdict", ""), "review_confidence": cur.get("confidence", ""),
                "review_summary": cur.get("summary", ""), "access": (c.get("access") or {}).get("text", ""),
                "review_reason": cur.get("reason", ""), "review_by": cur.get("by", ""),
                "review_test_request": cur.get("test_request", ""), "review_sink_check": cur.get("sink_check") or "",
                **_dast_detail(st, c, cur),
            })
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        if b.get("format") == "sarif":
            from .code.sarif import build_sarif
            sel = {c["key"] for c in cs}
            fidx = {c["finding_idx"] for c in cs if c.get("finding_idx") is not None}
            fs = [f for i, f in enumerate(st.findings) if i in fidx]
            # finding_idx 를 새 목록 기준으로 다시 매김
            remap = {i: n for n, i in enumerate(sorted(fidx))}
            cs2 = [{**c, "finding_idx": remap.get(c.get("finding_idx"))} if c.get("finding_idx") is not None else c
                   for c in st.candidates if c["key"] in sel]
            doc = build_sarif(fs, cs2, vds, root=str(st.root or ""))
            data = json.dumps(doc, ensure_ascii=False, indent=1).encode("utf-8")
            return self._send(200, data, "application/sarif+json; charset=utf-8",
                              {"Content-Disposition": f'attachment; filename="results-{stamp}.sarif"'})
        if b.get("format") == "csv":
            buf = io.StringIO()
            cols = (["delta"] if dres else []) + ["key", "type", "category", "origin", "title", "repo", "file", "line", "function", "method", "path",
                    "external_paths", "exposure", "auth", "inputs", "extra_fields", "sensitive_fields", "flags",
                    "access", "request_template", "payload_class", "oracle", "sink_code", "path_text",
                    "review_verdict", "review_confidence", "review_summary", "review_reason", "review_test_request"]
            for r in rows:
                r["payload_class"] = r["dast"].get("payload_class", "")
                r["oracle"] = r["dast"].get("oracle", "")
                r["sink_code"] = (r.get("sink") or {}).get("code", "")
                r["path_text"] = " → ".join(f"{x['label'] or x['kind']}@{x['file']}:{x['line']}" for x in r["taint_path"] if x.get("file"))
            w = _csv.writer(buf)
            w.writerow(cols)
            for r in rows:
                w.writerow([("; ".join(f"{i['name']}({i['where']}{',id' if i['id_like'] else ''})" for i in r[k]) if k == "inputs"
                             else " | ".join(map(str, r[k])) if isinstance(r[k], list) else r[k]) for k in cols])
            data = ("\ufeff" + buf.getvalue()).encode("utf-8")
            return self._send(200, data, "text/csv; charset=utf-8",
                              {"Content-Disposition": f'attachment; filename="candidates-{stamp}.csv"'})
        data = json.dumps({"exported_at": stamp, "run_id": st.run_id, "count": len(rows),
                           **({"baseline_run": flt.get("base"), "delta_mode": flt.get("delta", "new"), "delta_stats": dres["stats"]}
                              if dres else {}), "candidates": rows},
                          ensure_ascii=False, indent=1).encode("utf-8")
        return self._send(200, data, "application/json; charset=utf-8",
                          {"Content-Disposition": f'attachment; filename="candidates-{stamp}.json"'})

    def _candidates(self, q: dict, raw: bool = False):
        st = self.state
        vds = RV.verdicts()
        ty, pr, repo, qq, rv, cat = (q.get(k, "") for k in ("type", "prio", "repo", "q", "review", "cat"))
        res, prios = [], {}
        org = q.get("origin", "")
        from . import delta as DL
        dres = st.delta(q["base"]) if q.get("base") and q.get("base") != st.run_id else None
        dstat = dres["status"] if dres else None
        dmode = q.get("delta", "new")
        for c in st.candidates:
            if dstat is not None and not DL.wanted(dstat.get(c["key"], "new"), dmode):
                continue
            cur = (vds.get(c["key"]) or {}).get("current")
            eff = (cur or {}).get("priority") or c["priority"]
            if ty and c["type"] != ty or repo and c["repo"] != repo or cat and c["cat"] != cat:
                continue
            if org and (c.get("origin") or "code") != org:
                continue
            if rv == "none" and cur or rv and rv not in ("none", "any") and (not cur or cur["verdict"] != rv) or rv == "any" and not cur:
                continue
            en, front = c.get("entry") or {}, (c.get("entry") or {}).get("from") or {}
            if qq and qq.lower() not in " ".join(map(str, (c["title"], c["repo"], c["file"], c["fn"], c["cat"], *c.get("flags", []), en.get("path") or "", *(en.get("external_paths") or []),
                                                           front.get("path") or "", front.get("repo") or "", *(front.get("external_paths") or [])))).lower():
                continue
            prios[eff] = prios.get(eff, 0) + 1          # 우선순위 단추의 건수: 다른 거르기만 반영
            if pr and eff != pr:
                continue
            res.append((c, cur))
        if raw:
            return [c for c, _ in res[:int(q.get("limit", 20))]]
        off, lim = int(q.get("offset", 0)), min(int(q.get("limit", 300)), 3000)
        counts: dict = {}
        repos: dict = {}
        for c, cur in res:
            counts[c["type"]] = counts.get(c["type"], 0) + 1
            repos[c["repo"]] = repos.get(c["repo"], 0) + 1
        rstat: dict = {}
        for c in st.candidates:
            cur = (vds.get(c["key"]) or {}).get("current")
            rstat[cur["verdict"] if cur else "미검증"] = rstat.get(cur["verdict"] if cur else "미검증", 0) + 1
        return {"total": len(res), "counts": counts, "prios": prios, "repo_counts": repos, "review_stats": rstat, "delta_stats": dres["stats"] if dres else None,
                "facets": {"type": sorted({c["type"] for c in st.candidates}), "repo": sorted({c["repo"] for c in st.candidates}),
                           "cat": sorted({c["cat"] for c in st.candidates})},
                "items": [{"key": c["key"], "delta": dstat.get(c["key"]) if dstat is not None else None,
                           "type": c["type"], "cat": c["cat"], "priority": (cur or {}).get("priority") or c["priority"],
                           "code_priority": c["priority"], "origin": c.get("origin", "code"), "duplicate_of": (cur or {}).get("duplicate_of"),
                           "score": c["score"],
                           "title": c["title"], "repo": c["repo"], "file": c["file"], "line": c["line"], "fn": c["fn"],
                           "flags": c.get("flags", [])[:4], "auth": (c.get("entry") or {}).get("auth"),
                           "exposure": outside(c).get("exposure"),
                           "review": {"verdict": cur["verdict"], "source": cur.get("source"), "confidence": cur.get("confidence"),
                                      "mode": cur.get("mode")} if cur else None}
                          for c, cur in res[off:off + lim]]}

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
            for x in g.registrations():
                fid, e = x["fid"], {k: v for k, v in x.items() if k not in ("alts", "judged")}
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
                for n, line in find_lines(st.root / repo / f, ql):
                    out["code"].append({"repo": repo, "file": f, "line": n, "code": line.strip()[:240]})
                    if len(out["code"]) >= limit:
                        break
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
        out_nodes = [st.node_info(n) for n in sorted(nodes) if n in g.funcs]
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

    def _src(self, what: str, q: dict):
        """'소스' 메뉴 (analyzer/srcview.py)"""
        from .srcview import SourceView
        st = self.state
        with st.lock:
            v = getattr(st, "srcview", None)
            if v is None or v.g is not st.g:
                v = st.srcview = SourceView(st.root, st.g, st.candidates, R.one(st.only))
            elif v.n_cands != len(st.candidates):          # AI 가 후보를 더했다
                v.set_candidates(st.candidates)
        p, name, line = q.get("path", ""), q.get("name", ""), int(q.get("line") or 0)
        try:
            if what == "tree":
                return self._json(v.tree(p))
            if what == "file":
                return self._json(v.file(p))
            if what == "find":
                return self._json(v.find_file(q.get("q", "")))
            if what == "grep":
                return self._json(v.grep(q.get("q", ""), q.get("case") == "1", q.get("word") == "1", q.get("under", "")))
            if what == "def":
                return self._json(v.definition(name, p, line))
            if what == "refs":
                return self._json(v.usages(name, p, line))
        except (ValueError, OSError) as e:
            return self._err(str(e), 404)
        return self._err("not found", 404)

    def _source(self, repo: str, file: str, line: int) -> dict:
        st, g = self.state, self.state.g
        if (repo, file) not in st.files_set and not (st.root / repo / file).is_file():
            raise ValueError("파일 없음")
        p = (st.root / repo / file).resolve()
        if st.root.resolve() not in p.parents:
            raise ValueError("허용되지 않은 경로")
        lines = read_source(p).splitlines()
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
        for e in g.doors().values():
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
        notes = RV.repo_notes() if RV.REVIEW_DIR else {}
        for n in nodes:
            n["ai_note"] = notes.get(n["id"])
        repo_corr = [c for c in RV.corrections() if c.get("op") in ("add_link", "alias") or str(c.get("from_key", "")).startswith("repo:")] \
            if RV.REVIEW_DIR else []
        edges = [a for a in agg.values() if a["src"] != a["dst"]]
        for c in repo_corr:
            if c["op"] == "add_link" and c.get("status") != "rejected" and c["src_repo"] in g.aliases and c["dst_repo"] in g.aliases:
                edges.append({"src": c["src_repo"], "dst": c["dst_repo"], "type": "ai", "status": c["status"], "count": 1,
                              "samples": [{"file": c.get("file"), "line": c.get("line"), "repo": c["src_repo"], "confidence": "medium",
                                           "code": f"[{c['status']}] {c.get('kind')}", "reason": c.get("reason")}]})
        return {"nodes": nodes, "edges": edges, "systems": g.systems, "unmatched": g.unmatched_routes[:2000],
                "repo_corrections": repo_corr[:2000]}


_PAYLOAD_CLASS = {"SQLI": "sqli (boolean/time/error)", "NOSQLI": "nosqli ($ne/$gt/$where)", "CMDI": "os-command (;|&&`$())",
                  "PATH": "path-traversal (../, 인코딩)", "LFI": "file-include", "SSRF": "ssrf (내부 IP/메타데이터/DNS 리바인딩)",
                  "XSS": "xss (반사/저장)", "SSTI": "ssti ({{7*7}} 등)", "XXE": "xxe (외부 엔티티)", "DESER": "deserialization gadget",
                  "CODE": "code-injection", "LDAP": "ldap-injection", "XPATH": "xpath-injection", "PROTO": "prototype-pollution (__proto__)",
                  "REDIRECT": "open-redirect", "HEADER": "crlf/header-injection", "AUTHZ": "authz (다른 사용자/역할로 재요청)",
                  "IDOR": "idor (식별자 변경)", "MASS_ASSIGN": "mass-assignment (추가 필드)", "RACE": "race (동시 요청)", "PAY": "payment (금액·수량 바꾸기, 통지 위조, 같은 번호 다시 쓰기)", "LLM": "prompt/tool (대화로 도구 부르기, Host·Origin 바꾸기)", "GUARD": "bypass (Host·X-Forwarded-For 바꾸기, 알아보지 못하는 모양으로 보내기)",
                  "MOBILE": "mobile (앱 데이터 폴더 읽기, 다른 앱에서 화면 부르기, 인증 결과 바꾸기)", "DOS": "dos (큰 값/긴 입력)", "STATE_SKIP": "workflow-skip (단계 건너뛰기)"}


def _dast_detail(st, c: dict, cur: dict) -> dict:
    """DAST 연동용 상세: 경로(외부 입력 → … → 위험 지점), 진입점, 입력 파라미터, 페이로드 종류, 확인 기준"""
    out = {"taint_path": [], "source": None, "sink": None, "dast": {}}
    fi = c.get("finding_idx")
    f = st.findings[fi] if fi is not None and 0 <= fi < len(st.findings) else None
    en = outside(c)
    if f:
        steps = (f.get("paths") or [{}])[0].get("steps", [])
        out["taint_path"] = [{"kind": x.get("kind"), "label": x.get("label"), "repo": x.get("repo"), "file": x.get("file"),
                              "line": x.get("line"), "code": (x.get("code") or "")[:300], "flow": x.get("flow", ""),
                              "detail": (x.get("detail") or "")[:300]} for x in reversed(steps)]
        s = f["sink"]
        out["sink"] = {"category": s["cat"], "rule": s.get("rule"), "severity": s.get("sev"), "repo": s["repo"], "file": s["file"],
                       "line": s["line"], "code": s.get("code", "")[:300], "verdict": f["verdict"],
                       "source_confirmed": bool(f.get("source_confirmed"))}
        flow = (steps[0].get("flow") if steps else "") or ""
        out["source"] = {"flow": flow[:500]}
    inputs = (c.get("facts") or {}).get("inputs") or []
    out["dast"] = {
        "method": en.get("method", ""), "path": en.get("path", ""), "external_paths": en.get("external_paths", []),
        "params": [{"name": i.get("name"), "in": i.get("where"), "type": i.get("type", "")} for i in inputs][:30],
        "payload_class": _PAYLOAD_CLASS.get(c.get("cat", ""), c.get("cat", "")),
        "auth_required": (en.get("auth") or "") not in ("PUBLIC", ""),
        "request_template": c.get("request_template") or cur.get("test_request") or "",
        "key_conditions": cur.get("key_conditions") or [],
        "payload_hint": cur.get("payload_hint") or ((f or {}).get("sink") or {}).get("probe", ""),
        "template_engine": ((f or {}).get("sink") or {}).get("engine", ""),
        "oracle": {"SQLI": "에러 메시지/응답 길이·시간 차이", "CMDI": "시간 지연/OOB DNS", "SSRF": "OOB 콜백/내부 응답",
                   "XSS": "응답에 페이로드 그대로 반사", "PATH": "/etc/passwd 등 파일 내용", "REDIRECT": "Location 헤더가 외부 도메인",
                   "AUTHZ": "다른 계정/권한 없는 토큰으로도 200", "IDOR": "남의 리소스가 반환", "RACE": "한도 초과 처리/중복 처리", "PAY": "주문 상태·잔액·결제 금액이 바뀜",
                   "MASS_ASSIGN": "추가 필드가 저장됨"}.get(c.get("cat", ""), "응답 차이 확인"),
    }
    return out


class LocalServer(ThreadingHTTPServer):
    """같은 포트에 서버가 두 개 뜨지 않게 한다.
    (Windows 는 SO_REUSEADDR 이면 이미 사용 중인 포트에도 바인딩되어, 엉뚱한 서버가 응답할 수 있음)"""
    allow_reuse_address = os.name != "nt"
    daemon_threads = True

    def server_bind(self):
        import socket
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        TCPServer.server_bind(self)     # HTTPServer 의 것은 이 PC 의 이름을 DNS 에 물어보는데, 맥이나 사내망에서는 그것만으로 몇십 초를 멈춘다. 쓰지 않는 값이다
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]


def serve(out: Path, port: int, workers: int, open_browser: bool, root: Path | None = None,
          load: str | None = None, token: bool = False) -> None:
    out = out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    RV.set_dir(out / "review")
    state = State(out, workers)
    Handler.state = state
    Handler.token = secrets.token_urlsafe(18) if token else ""
    Handler.allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    try:
        httpd = LocalServer(("127.0.0.1", port), Handler)
    except OSError as e:
        raise SystemExit(f"포트 {port} 를 열 수 없습니다 (이미 실행 중인 대시보드가 있거나 다른 프로그램이 사용 중): {e}\n"
                         f"  기존 창을 종료하거나 --port 로 다른 포트를 지정하세요.")
    url = f"http://127.0.0.1:{port}/" + (f"?t={Handler.token}" if token else "")
    print("=" * 70)
    print(" Code Path Analyzer 로컬 대시보드 (이 PC에서만 접속 가능)")
    print(f" 접속 URL: {url}")
    print(f" 결과 저장 위치: {out}")
    print(f" AI 검증: {'설정됨 (' + LLM.load_settings().get('LLM_MODEL', '') + ')' if LLM.configured() else '미설정 → 코드 분석만 (설정 탭에서 지정)'}")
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
