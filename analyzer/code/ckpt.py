"""역추적(trace) 중간 저장 — 분석이 멈추거나 죽어도 같은 출력 폴더로 다시 돌리면 이어서 한다.

- 출력 폴더의 trace_ckpt.sqlite 에 sink 결과를 N개(기본 500) 단위로 기록한다.
- 지금 처리 중인 sink 는 매번 기록해 두고, 다시 시작할 때 "이전 실행이 여기서 멈춤" 으로 알린다 (그 sink 부터 다시 추적).
- 서명(캐시 버전 · 분석기 코드 · sink 목록 · 그래프 크기)이 바뀌면 저장된 결과는 버리고 처음부터 한다.
- CA_TRACE_CKPT=0 이면 끈다.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path


def sink_key(s: dict) -> str:
    return json.dumps([s.get("repo"), s.get("file"), s.get("fid"), s.get("line"), s.get("rule"), s.get("cat"),
                       (s.get("code") or "")[:200]], ensure_ascii=False)


def _code_hash() -> str:
    h = hashlib.sha1()
    root = Path(__file__).resolve().parent.parent
    for p in sorted(root.rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        try:
            h.update(p.read_bytes())
        except OSError:
            pass
    return h.hexdigest()


def graph_signature(g, keys: list[str]) -> str:
    from .graph import CACHE_VERSION
    h = hashlib.sha1()
    h.update(f"{CACHE_VERSION}|{_code_hash()}|{len(g.funcs)}|{len(g.calls)}|{len(g.entries)}|{len(keys)}".encode())
    for k in keys:
        h.update(k.encode("utf-8", "replace"))
    return h.hexdigest()


class TraceCheckpoint:
    def __init__(self, out_dir: Path, sig: str, every: int = 500):
        self.every = max(1, every)
        self.path = Path(out_dir) / "trace_ckpt.sqlite"
        self.con = sqlite3.connect(str(self.path))
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=OFF")
        self.con.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        self.con.execute("CREATE TABLE IF NOT EXISTS results (k TEXT PRIMARY KEY, r TEXT)")
        meta = dict(self.con.execute("SELECT k, v FROM meta").fetchall())
        self.prev_current = None
        if meta.get("sig") != sig:
            self.con.execute("DELETE FROM results")
            self.con.execute("DELETE FROM meta")
            self.con.execute("INSERT OR REPLACE INTO meta VALUES ('sig', ?)", (sig,))
            self.con.commit()
            self.done = {}
        else:
            self.done = {k: r for k, r in self.con.execute("SELECT k, r FROM results")}
            self.prev_current = meta.get("current")
            if meta.get("complete") == "1":
                self.prev_current = None
        self.pending: list[tuple[str, str]] = []

    def get(self, k: str):
        """저장된 결과: (True, 결과 또는 None) / 없으면 (False, None)"""
        r = self.done.get(k)
        if r is None:
            return False, None
        return True, json.loads(r)

    def start(self, k: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO meta VALUES ('current', ?)", (k,))
        self.con.commit()

    def add(self, k: str, result) -> None:
        try:
            self.pending.append((k, json.dumps(result, ensure_ascii=False)))
        except (TypeError, ValueError):
            return                     # 직렬화 안 되는 결과는 저장하지 않음 (다음 실행에서 다시 계산)
        if len(self.pending) >= self.every:
            self.flush()

    def flush(self) -> None:
        if self.pending:
            self.con.executemany("INSERT OR REPLACE INTO results VALUES (?, ?)", self.pending)
            self.con.commit()
            self.pending = []

    def finish(self) -> None:
        self.flush()
        self.con.execute("INSERT OR REPLACE INTO meta VALUES ('complete', '1')")
        self.con.execute("DELETE FROM meta WHERE k = 'current'")
        self.con.commit()
        self.con.close()


def open_checkpoint(out_dir, g, sinks: list[dict]):
    if not out_dir or os.environ.get("CA_TRACE_CKPT", "1") == "0":
        return None, None
    keys, seen = [], {}
    for s in sinks:                    # 같은 키가 여러 번 나오면 순번을 붙여 구분
        k = sink_key(s)
        n = seen.get(k, 0)
        seen[k] = n + 1
        keys.append(k if n == 0 else f"{k}#{n}")
    try:
        return TraceCheckpoint(Path(out_dir), graph_signature(g, keys),
                               int(os.environ.get("CA_TRACE_CKPT_EVERY", "500"))), keys
    except sqlite3.Error as e:
        print(f"[trace] 중간 저장을 열지 못함 (이어서 하기 없이 진행): {e}")
        return None, None
