"""그래프 스냅샷 — 다 만든 그래프를 출력 폴더에 저장해 두고, 같은 입력으로 다시 돌릴 때(이어서 하기) 다시 만들지 않고 불러온다.

서명(아래 입력이 하나라도 바뀌면 새로 만든다):
  레포 캐시 메타(커밋·버전) · 인벤토리 · 분석 폴더/필터 · 별칭 파일 · 사용자 규칙(rules/*.yml) ·
  승인된 호출 관계 보정/검증 함수 · 그래프를 만드는 분석기 코드(아래) · 캐시 버전
분석기 코드는 그래프 생성 모듈(graph.py·sinks.py·review/store.py)에서 import 로 닿는 파일만 본다.
  → 보고서·인가 분석·DAST·대시보드 코드만 바뀐 업데이트 후 '이어서 하기'는 그래프를 다시 만들지 않는다.
CA_GRAPH_SNAPSHOT=0 이면 끈다. 메모리가 모자라면 저장만 건너뛴다(분석은 계속).
"""
from __future__ import annotations

import ast
import gc
import hashlib
import json
import os
import pickle
from pathlib import Path

SNAP = "graph.snapshot.pkl"
SIG = "graph.snapshot.sig"


def _enabled() -> bool:
    return os.environ.get("CA_GRAPH_SNAPSHOT", "1") != "0"


_PKG = Path(__file__).resolve().parent.parent          # analyzer/
GRAPH_ROOTS = ("code/graph.py", "code/sinks.py", "review/store.py")   # run._build / server 가 그래프를 만들 때 쓰는 모듈


def _import_lines(path: Path) -> list:
    """import 문들. 분석을 시작할 때마다 분석기 파일 전부에 대해 하는 일이라 파일 전체를 구문 분석하지 않고 import 로 시작하는 줄만 읽는다"""
    try:
        lines = path.read_text(encoding="utf-8").split("\n")
    except (OSError, ValueError):
        return []
    out, i = [], 0
    while i < len(lines):
        s = lines[i].strip()
        i += 1
        if s.startswith(("from ", "import ")):
            while ("(" in s and ")" not in s or s.endswith("\\")) and i < len(lines):
                s = s.rstrip("\\") + " " + lines[i].split("#")[0].strip()
                i += 1
            try:
                out += ast.parse(s).body
            except (SyntaxError, ValueError):
                pass                                         # 설명글의 한 줄이다
    return out


def _imports(path: Path) -> set[Path]:
    """한 모듈이 import 하는 analyzer 패키지 안의 파일 (함수 안 지연 import 포함)"""
    out, here = set(), path.parent
    for n in _import_lines(path):
        if isinstance(n, ast.ImportFrom):
            if n.level:                                    # from .x import y / from ..x import y
                base = here
                for _ in range(n.level - 1):
                    base = base.parent
            elif n.module and n.module.split(".")[0] == _PKG.name:
                base, n_mod = _PKG.parent, n.module      # from analyzer.code.x import y
            else:
                continue
            mod = n.module or ""
            cands = []
            stem = base.joinpath(*mod.split(".")) if mod else base
            cands.append(stem.with_suffix(".py") if mod else stem / "__init__.py")
            cands.append(stem / "__init__.py")
            for a in n.names:                              # from . import gsnap → ./gsnap.py
                cands.append(stem / f"{a.name}.py")
            out |= {c.resolve() for c in cands if c.is_file()}
        elif isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split(".")[0] == _PKG.name:
                    stem = _PKG.parent.joinpath(*a.name.split("."))
                    for c in (stem.with_suffix(".py"), stem / "__init__.py"):
                        if c.is_file():
                            out.add(c.resolve())
    return out


def graph_code_files() -> list[Path]:
    """그래프 생성에 쓰이는 분석기 파일 (import 로 닿는 범위 전체)"""
    seen, todo = set(), [(_PKG / r).resolve() for r in GRAPH_ROOTS if (_PKG / r).is_file()]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        todo += [x for x in _imports(f) if x not in seen]
        init = f.parent / "__init__.py"                    # 패키지 초기화 코드도 실행된다
        if init.is_file() and init.resolve() not in seen:
            todo.append(init.resolve())
    return sorted(seen)


def graph_code_hash() -> str:
    h = hashlib.sha1()
    for f in graph_code_files():
        try:
            h.update(f.relative_to(_PKG).as_posix().encode())
            h.update(f.read_bytes())
        except (OSError, ValueError):
            h.update(b"?")
    return h.hexdigest()


def signature(root: Path, only, caches: list, inventory: dict, alias_paths: list, rules_dir: Path | None) -> str:
    from .graph import CACHE_VERSION
    h = hashlib.sha1()
    h.update(f"{CACHE_VERSION}|{graph_code_hash()}|{Path(root).resolve()}|{only or ''}".encode())
    for c in sorted(str(x) for x in caches):
        p = Path(c)
        meta = p.with_suffix(".meta")
        try:
            h.update(p.name.encode())
            h.update(meta.read_bytes() if meta.exists() else str(p.stat().st_size).encode())
        except OSError:
            h.update(b"?")
    h.update(json.dumps(inventory, sort_keys=True, ensure_ascii=False, default=str).encode())
    for a in alias_paths or []:
        try:
            h.update(Path(a).read_bytes())
        except OSError:
            pass
    if rules_dir and Path(rules_dir).is_dir():
        for p in sorted(Path(rules_dir).glob("*.yml")):
            h.update(p.name.encode())
            h.update(p.read_bytes())
    try:
        from ..review import store as RV
        acc = [c for c in RV.corrections() if c.get("status") == "accepted"]
        h.update(json.dumps(acc, sort_keys=True, ensure_ascii=False, default=str).encode())
    except Exception:  # noqa: BLE001
        h.update(b"no-review")
    return h.hexdigest()


STATE = "dashboard_state.pkl"     # 분석 끝에 저장: 진입점 프로파일·사각지대·해석률·룰 후보 (불러오기 때 다시 계산하지 않음)


def load(out: Path, sig: str | None):
    """sig=None: 서명 검사 없이 읽음 — 이미 끝난 분석을 '불러오기' 할 때 (결과가 그때 그래프로 만들어졌으므로 그대로 쓴다)"""
    if not _enabled() and sig is not None:
        return None
    sp, gp = Path(out) / SIG, Path(out) / SNAP
    try:
        if not gp.exists() or (sig is not None and (not sp.exists() or sp.read_text(encoding="utf-8").strip() != sig)):
            return None
    except OSError:
        return None
    gc_on = gc.isenabled()
    gc.disable()
    try:
        with open(gp, "rb") as fh:
            g = pickle.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[graph] 스냅샷을 읽지 못해 새로 만듭니다: {e}")
        return None
    finally:
        gc.freeze()
        if gc_on:
            gc.enable()
    print(f"[graph] 저장된 그래프 스냅샷을 불러옴 (다시 만들지 않음): 함수 {len(g.funcs):,} / 호출 {len(g.calls):,} / "
          f"진입점 {len(g.entries):,} / sink {len(g.sinks):,}")
    return g


def save_state(out: Path, g) -> None:
    """대시보드용 계산 결과 저장 (불러오기에서 재사용)"""
    st = {k: getattr(g, k) for k in ("entry_profiles", "blind_info", "coverage", "wrappers") if getattr(g, k, None) is not None}
    tmp = Path(out) / (STATE + ".tmp")
    try:
        with open(tmp, "wb") as fh:
            pickle.dump(st, fh, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, Path(out) / STATE)
    except (MemoryError, OSError, pickle.PicklingError, RecursionError) as e:
        print(f"[graph] 대시보드 상태 저장 건너뜀: {e}")
        try:
            tmp.unlink()
        except OSError:
            pass


def load_state(out: Path) -> dict | None:
    p = Path(out) / STATE
    if not p.exists():
        return None
    try:
        with open(p, "rb") as fh:
            return pickle.load(fh)
    except Exception as e:  # noqa: BLE001
        print(f"[load] 저장된 대시보드 상태를 읽지 못함 ({e}) — 다시 계산")
        return None


def _tight(g) -> int:
    """적을 메모리가 모자라면 더 필요한 양(MB). 적는 동안 객체마다 번호를 매긴 표를 들어, 그래프가 가장 클 때 그만큼이 더 든다 (함수 16만 개인 앱에서 0.6GB, 37만 개면 1.7GB)"""
    need = (45 * len(g.funcs) + 6 * len(g.calls)) * 60 >> 20
    if need < 300:
        return 0
    from ..appunpack import ram_mb
    return need if ram_mb(free=True) < need + 700 else 0


def save(out: Path, sig: str, g) -> None:
    if not _enabled():
        return
    gp, sp = Path(out) / SNAP, Path(out) / SIG
    if need := _tight(g):
        print(f"[graph] 그래프 스냅샷 저장 건너뜀 (남은 메모리가 적음: {need:,}MB 가 더 필요) — 분석은 계속. 이어서 하거나 결과를 다시 불러올 때 그래프를 새로 만듭니다")
        for p in (gp, sp):                                # 전에 저장한 것은 이 분석의 그래프가 아니다
            p.unlink(missing_ok=True)
        return
    tmp = gp.with_suffix(".tmp")
    try:
        with open(tmp, "wb") as fh:
            pickle.dump(g, fh, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(tmp, gp)
        sp.write_text(sig, encoding="utf-8")
        print(f"[graph] 그래프 스냅샷 저장 ({gp.stat().st_size / 1e6:,.0f}MB) — 이어서 할 때 다시 만들지 않음")
    except (MemoryError, OSError, pickle.PicklingError, RecursionError, TypeError, AttributeError) as e:
        print(f"[graph] 그래프 스냅샷 저장 건너뜀 ({type(e).__name__}) — 분석은 계속")
        for p in (tmp, sp):
            try:
                p.unlink()
            except OSError:
                pass
