"""역추적(trace) 중간 저장 — 분석이 멈추거나 죽어도 같은 출력 폴더로 다시 돌리면 이어서 한다.

- 출력 폴더의 trace_ckpt.sqlite 에 sink 결과를 N개(기본 500) 단위로 기록한다.
- 지금 처리 중인 sink 는 매번 기록해 두고, 다시 시작할 때 "이전 실행이 여기서 멈춤" 으로 알린다 (그 sink 부터 다시 추적).
- 서명(캐시 버전 · 분석기 코드 · 소스 · sink 목록 · 그래프 크기)이 바뀌면 저장된 결과는 버리고 처음부터 한다.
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


def graph_signature(g, keys: list[str]) -> dict:
    """서명 구성 요소 (어느 것이 달라졌는지 알려 주기 위해 나눠 저장)"""
    from .graph import CACHE_VERSION
    h = hashlib.sha1()
    for k in keys:
        h.update(k.encode("utf-8", "replace"))
    return {"cache_version": str(CACHE_VERSION), "code": _code_hash(), "source": getattr(g, "source_sig", ""),
            "graph": f"{len(g.funcs)}|{len(g.calls)}|{len(g.entries)}", "sinks": h.hexdigest()}


_PART_LABEL = {"cache_version": "캐시 버전", "code": "분석기 코드(git pull 등)", "source": "소스 · 설정 내용", "graph": "그래프 크기(소스·설정 변경)",
               "sinks": "sink 목록(소스·규칙 변경)"}


class TraceCheckpoint:
    def __init__(self, out_dir: Path, sig: dict, every: int = 500, fname: str = "trace_ckpt.sqlite", what: str = "trace"):
        self.every = max(1, every)
        self.what = what
        self.path = Path(out_dir) / fname
        self.con = sqlite3.connect(str(self.path))
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=OFF")
        self.con.execute("CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)")
        self.con.execute("CREATE TABLE IF NOT EXISTS results (k TEXT PRIMARY KEY, r TEXT)")
        meta = dict(self.con.execute("SELECT k, v FROM meta").fetchall())
        self.prev_current = None
        n_saved = self.con.execute("SELECT count(*) FROM results").fetchone()[0]
        try:
            old = json.loads(meta.get("sig") or "{}")
        except ValueError:
            old = {}
        if not isinstance(old, dict):
            old = {}
        if isinstance(old.get("graph"), str) and old["graph"].count("|") == 3:
            old["graph"] = old["graph"].rsplit("|", 1)[0]     # 예전 형식(대상 개수 포함)과 호환
        changed = [k for k in sig if old.get(k) != sig[k]]
        force = os.environ.get("CA_TRACE_RESUME_FORCE") == "1"
        if changed and force and old and "code" in changed and set(changed) <= {"code", "sinks"}:
            print(f"[{self.what}] 분석기 코드가 바뀌었지만 CA_TRACE_RESUME_FORCE=1 → 저장분 {n_saved:,}개 중 같은 항목을 그대로 사용 "
                  f"(이전 버전 결과가 섞일 수 있음)")
            changed = [k for k in changed if k != "code"]
        if changed == ["sinks"] and old:
            # 그래프·코드는 같고 대상 목록만 바뀜(규칙 추가/제외 등): 항목별 키가 같은 저장분은 그대로 유효
            print(f"[{self.what}] 대상 목록이 바뀜 — 저장분 {n_saved:,}개 중 키가 같은 항목만 재사용, 나머지는 새로 계산")
            self.con.execute("INSERT OR REPLACE INTO meta VALUES ('sig', ?)", (json.dumps(sig),))
            self.con.execute("DELETE FROM meta WHERE k IN ('complete', 'final')")
            self.con.commit()
            changed = []
        if changed:
            if n_saved:
                print(f"[{self.what}] 중간 저장 {n_saved:,}개를 쓰지 않고 처음부터: 바뀐 것 = "
                      + ", ".join(_PART_LABEL.get(k, k) for k in changed)
                      + ("  (분석기 코드만 바뀐 경우 CA_TRACE_RESUME_FORCE=1 로 그대로 쓸 수 있음)" if changed == ["code"] else ""))
            else:
                print(f"[{self.what}] 중간 저장 없음 — 처음부터 (이후 {self.every:,}개마다 저장)")
            self.con.execute("DELETE FROM results")
            self.con.execute("DELETE FROM meta")
            self.con.execute("INSERT OR REPLACE INTO meta VALUES ('sig', ?)", (json.dumps(sig),))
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

    def put_meta(self, k: str, v: str) -> None:
        self.con.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (k, v))
        self.con.commit()

    def get_meta(self, k: str):
        r = self.con.execute("SELECT v FROM meta WHERE k = ?", (k,)).fetchone()
        return r[0] if r else None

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


def open_named(out_dir, g, keys: list[str], fname: str, what: str):
    """다른 단계(인가 분석 등)용 중간 저장: keys = 그 단계의 작업 단위 키 목록"""
    if not out_dir or os.environ.get("CA_TRACE_CKPT", "1") == "0":
        return None
    try:
        return TraceCheckpoint(Path(out_dir), graph_signature(g, keys), int(os.environ.get("CA_TRACE_CKPT_EVERY", "500")),
                               fname=fname, what=what)
    except sqlite3.Error as e:
        print(f"[{what}] 중간 저장을 열지 못함 (이어서 하기 없이 진행): {e}")
        return None
