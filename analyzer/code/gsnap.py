"""그래프 스냅샷 — 다 만든 그래프를 출력 폴더에 저장해 두고, 같은 입력으로 다시 돌릴 때(이어서 하기) 다시 만들지 않고 불러온다.

서명(아래 입력이 하나라도 바뀌면 새로 만든다):
  레포 캐시 메타(커밋·버전) · 인벤토리 · 분석 폴더/필터 · 별칭 파일 · 사용자 규칙(rules/*.yml) ·
  승인된 호출 관계 보정/검증 함수 · 분석기 코드 · 캐시 버전
CA_GRAPH_SNAPSHOT=0 이면 끈다. 저장 중 메모리가 모자라면 저장만 건너뛴다(분석은 계속).
"""
from __future__ import annotations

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


def signature(root: Path, only, caches: list, inventory: dict, alias_paths: list, rules_dir: Path | None) -> str:
    from .ckpt import _code_hash
    from .graph import CACHE_VERSION
    h = hashlib.sha1()
    h.update(f"{CACHE_VERSION}|{_code_hash()}|{Path(root).resolve()}|{only or ''}".encode())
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


def load(out: Path, sig: str):
    if not _enabled():
        return None
    sp, gp = Path(out) / SIG, Path(out) / SNAP
    try:
        if not gp.exists() or not sp.exists() or sp.read_text(encoding="utf-8").strip() != sig:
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


def save(out: Path, sig: str, g) -> None:
    if not _enabled():
        return
    gp, sp = Path(out) / SNAP, Path(out) / SIG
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
