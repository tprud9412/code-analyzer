"""analyze / trace 실행 진입점."""
from __future__ import annotations

import contextlib
import json
import re
from pathlib import Path

from .. import inventory as inv_mod
from ..common import FAULTS, holding
from . import sinks as S
from .. import repos as R
from .graph import Graph, extract_all
from .report import build_report, write_findings
from .trace import Tracer, trace_all

RULES_DIR = Path(__file__).resolve().parent.parent.parent / "rules"
ALIAS_EXTRA: list[Path] = []   # cli --aliases


def alias_files(root: Path) -> list[Path]:
    """수동 서비스 별칭: rules/aliases.yml, <분석 폴더>/aliases.yml, --aliases 지정 파일"""
    return [RULES_DIR / "aliases.yml", Path(root) / "aliases.yml", *ALIAS_EXTRA]


def _inventory(root: Path, out: Path, workers: int, repos: list[Path] | None = None) -> dict:
    # 폴더가 바뀔 수 있으므로 매번 새로 스캔 (빠름)
    inv_mod.run_inventory(root, out, workers, repos)
    return {r["repo"]: r for r in json.loads((out / "inventory.json").read_text(encoding="utf-8"))}


def pick_repos(root: Path, only: str | None) -> list[Path]:
    """분석할 레포들. 고를 것이 없으면 이유를 알리고 멈춘다"""
    repos = R.select(root, only)
    if not repos or repos == [root]:
        raise SystemExit(f"분석할 레포를 찾지 못했습니다: {root}" + (f" (레포 필터 '{only}' 에 맞는 것이 없습니다)" if only else ""))
    print(f"[analyze] 대상 폴더 {root} / 레포 {len(repos)}개" + (f" ({repos[0].name})" if len(repos) == 1 else ""))
    if not only and (rest := R.outside(root, repos)):
        print(f"[주의] 레포 밖에 따로 놓인 소스 파일 {len(rest)}개는 분석하지 않습니다: {', '.join(rest[:5])}{' …' if len(rest) > 5 else ''}")
    return repos


def _build(root: Path, out: Path, workers: int, only: str | None,
           cache_dir: Path | None = None) -> tuple[Graph, dict]:
    FAULTS.clear()
    S.load_custom_rules(RULES_DIR)
    from ..review import store as RV
    RV.set_dir(out / "review")   # 승인된 호출 관계 보정을 그래프에 반영
    RV.apply_sanitizers()        # 승인된 프로젝트 고유 검증 함수
    if not root.is_dir():
        raise SystemExit(f"폴더가 없습니다: {root}")
    repos = pick_repos(root, only)
    inventory = _inventory(root, out, workers, repos)
    caches = extract_all(root, repos, cache_dir or (out / "cache"), workers)
    from . import gsnap
    sig = gsnap.signature(root, only, caches, inventory, alias_files(root), RULES_DIR)
    g = gsnap.load(out, sig)           # 같은 입력으로 이어서 할 때: 다시 만들지 않고 불러옴
    if g is None:
        g = Graph(root, inventory, alias_files(root))
        g.load(caches)
        g.build()
        gsnap.save(out, sig, g)
    g.source_sig = sig              # 이어서 하기(ckpt)가 소스가 그대로인지 확인할 때 쓴다
    return g, inventory


def _watchdog(out: Path):
    """분석이 한 곳에서 오래 멈추면(정규식 역추적 폭발 등) 그 위치를 out/hang_trace.txt 에 남긴다.
    기본 10분마다 (CA_WATCHDOG_SEC 로 조정, 0 이면 끔). 분석 결과에는 영향 없음.

    faulthandler.dump_traceback_later 는 쓰지 않는다: 돌고 있는 스택을 잠금 없이 읽어 10분이 되는 순간 프로세스가 통째로 죽는 일이 있었다.
    파이썬 스레드는 정규식 엔진이 도는 동안에는 깨어나지 못하므로, 짧은 간격으로 마지막 위치를 적어 두어 멈추기 직전 자리를 남긴다."""
    import os
    import sys
    import threading
    import time
    import traceback
    try:
        sec = int(os.environ.get("CA_WATCHDOG_SEC", "600"))
    except ValueError:
        sec = 600
    if sec <= 0:
        return None
    path, main_id, stop, t0 = out / "hang_trace.txt", threading.get_ident(), threading.Event(), time.time()
    head = f"# {sec}초 넘게 걸린 시점마다 실행 위치(스택)를 기록합니다. 비어 있으면 멈춤 없음.\n"
    try:
        path.write_text(head, encoding="utf-8")
    except OSError:
        return None

    def watch():
        log, nxt = [], sec
        while not stop.wait(min(30, sec)):
            el = time.time() - t0
            if el < sec - 60:
                continue
            fr = sys._current_frames().get(main_id)
            where = "".join(traceback.format_stack(fr)[-25:]) if fr else ""
            fr = None                                   # 프레임을 붙들고 있으면 지역 변수가 해제되지 않는다
            if el >= nxt:
                log = (log + [f"\n== {int(el)}초\n{where}"])[-20:]
                nxt = el + sec
            try:
                path.write_text(head + "".join(log) + f"\n== 마지막으로 본 위치 ({int(el)}초)\n{where}", encoding="utf-8")
            except OSError:
                pass

    threading.Thread(target=watch, daemon=True, name="ca-watchdog").start()
    return stop


def _watchdog_stop(stop) -> None:
    if stop is not None:
        stop.set()


@contextlib.contextmanager
def watched(out: Path):
    """분석 한 번을 감싼다 (명령줄 · 대시보드): 오래 걸리면 어디를 돌고 있는지 남기고, 읽은 소스는 끝날 때까지 들고 있는다"""
    wd = _watchdog(out)
    try:
        with holding():
            yield
    finally:
        _watchdog_stop(wd)


def analyze(root: Path, out: Path, workers: int = 4, only: str | None = None,
            cache_dir: Path | None = None) -> None:
    root, only = R.single(root, only)           # 레포 하나를 줬으면 상위 폴더 + 그 레포만
    out.mkdir(parents=True, exist_ok=True)
    from .. import history
    meta = history.run_meta(root, only)
    (out / "run.json").write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
    with watched(out):
        g, inventory = _build(root, out, workers, only, cache_dir)
        findings = trace_all(g, ckpt_dir=out)
        write_findings(findings, out)   # 뒤 단계(인가 분석·보고서)에서 멈춰도 취약점 결과는 남김
        build_report(g, findings, out, root, inventory)
    from .. import db as DBM
    if DBM.get():
        run_id = meta["run_id"]
        stats = json.loads((out / "summary.json").read_text(encoding="utf-8")) if (out / "summary.json").exists() else {}
        DBM.get().save_run(run_id, meta, stats,
                           findings, getattr(g, "candidates", None) or [])
        print(f"[db] 분석 '{run_id}' 저장 → {DBM.get().path}")


def trace(root: Path, out: Path, locations: list[str], workers: int = 4, cache_dir: Path | None = None) -> None:
    """locations: 'repo/path/File.java:123' 형식. 레포 경로는 --root 기준. 레포 하나를 줬으면 그 안의 경로만 적어도 된다"""
    root, only = R.single(root)
    g, inventory = _build(root, out, workers, only, cache_dir)
    t = Tracer(g)
    repos = sorted({f["repo"] for f in g.funcs.values()}, key=len, reverse=True)
    results = []
    for loc in locations:
        m = re.match(r"(.+):(\d+)$", loc.replace("\\", "/"))
        if not m:
            print(f"[trace] 형식 오류: {loc} (예: group/repo/src/A.java:120)")
            continue
        path, line = m.group(1), int(m.group(2))
        repo = next((r for r in repos if path.startswith(r + "/")), None)
        if repo is None and (repo := R.one(only)):
            path = repo + "/" + path
        if not repo:
            print(f"[trace] 레포를 찾지 못함: {path}")
            continue
        r = t.trace_location(repo, path[len(repo) + 1:], line)
        if r is None:
            print(f"[trace] {loc}: 추적 결과 없음 (함수 밖이거나 외부 값이 흘러들지 않음)")
            continue
        results.append(r)
        print(f"\n[trace] {loc}\n  판정: {r['verdict_label']} / 신뢰도 {r['confidence']} / 경로 {r['path_count']}개")
        for s in reversed(r["paths"][0]["steps"]):
            where = f"{s.get('repo', '')}/{s.get('file', '')}:{s.get('line', '')}" if s.get("file") else ""
            print(f"    [{s['kind']:8}] {s.get('label', ''):50} {where}")
            if s.get("reason"):
                print(f"               근거: {s['reason']}")
            if s.get("flow"):
                print(f"               흐름: {s['flow']}")
    if results:
        build_report(g, results, out / "trace", root, inventory)
