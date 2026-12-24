"""작업 기록: 명령줄(app · analyze · all)로 돌렸든 대시보드로 돌렸든, 결과 폴더가 어디든 대시보드 '지난 분석' 에 보이게 한다.

~/.code-analyzer/runs/<회차 id>.json  무엇을 언제 돌렸고 결과가 어디 있는지 (경로·상태·건수만, 분석한 코드는 넣지 않는다)
~/.code-analyzer/runs/<회차 id>.log   명령줄 실행의 화면 출력

- 위치 변경: CA_HISTORY_DIR. 남기지 않기: CA_NO_HISTORY=1 (벤치).
- 결과 폴더가 시스템 임시 폴더 안이면 남기지 않는다 (테스트. CA_HISTORY_DIR 을 직접 정했을 때는 남긴다).
- 같은 결과 폴더로 다시 돌리면 앞 회차의 결과 파일은 덮어써진다. 기록은 남고, 불러오기만 되지 않는다.
기록에 실패해도 분석은 계속한다.
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CURRENT: "Run | None" = None


def folder() -> Path:
    return Path(os.environ.get("CA_HISTORY_DIR") or Path.home() / ".code-analyzer" / "runs")


def _skip(out: Path) -> bool:
    if os.environ.get("CA_NO_HISTORY") == "1":
        return True
    return not os.environ.get("CA_HISTORY_DIR") and out.is_relative_to(Path(tempfile.gettempdir()).resolve())


def _read(p: Path) -> dict | None:
    try:
        v = json.loads(p.read_text(encoding="utf-8"))
        return v if isinstance(v, dict) else None
    except (OSError, ValueError):
        return None


class _Tee(io.TextIOBase):
    def __init__(self, orig, fh):
        self.orig, self.fh = orig, fh

    def write(self, s):
        try:
            self.fh.write(s)
        except (OSError, ValueError):
            pass
        return self.orig.write(s)

    def flush(self):
        self.orig.flush()


class Run:
    def __init__(self, rec: dict):
        self.rec, self.id = rec, rec["id"]
        self.path = folder() / f"{self.id}.json"
        self._out = self._fh = None

    def save(self) -> None:
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.rec, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as e:
            print(f"[history] 작업 기록을 쓰지 못함: {e}", file=sys.stderr)

    def tee(self) -> None:
        """화면 출력을 기록 파일에도 남긴다"""
        try:
            self._fh = open(self.path.with_suffix(".log"), "w", encoding="utf-8", errors="replace", buffering=1)
        except OSError:
            return
        self._out, sys.stdout = sys.stdout, _Tee(sys.stdout, self._fh)

    def finish(self, status: str, error: str = "") -> None:
        global CURRENT
        summ = _read(Path(self.rec["out"]) / "summary.json") if status == "done" and self.rec["analyzed"] else None
        self.rec.update(status=status, error=str(error)[:500], finished=time.time(), summary=summ)
        self.save()
        if self._fh:
            if error:
                self._fh.write(f"\n[오류] {error}\n")
            sys.stdout = self._out
            self._fh.close()
            self._fh = None
        if CURRENT is self:
            CURRENT = None


def _given_id() -> str | None:
    """대시보드가 띄운 명령줄 작업: 결과 폴더 이름과 회차 id 가 같게 정해 준 값"""
    v = os.environ.get("CA_RUN_ID", "")
    return v if re.fullmatch(r"[\w\-]+", v) else None


def start(kind: str, out: Path, root: Path, only: str | None = None, name: str = "", run_id: str | None = None,
          analyzed: bool = True) -> Run | None:
    """kind: app / analyze / all / dashboard. analyzed=False 는 앱을 풀기만 하는 작업"""
    global CURRENT
    out = Path(out).resolve()
    if _skip(out):
        return None
    run_id = run_id or _given_id()
    d = folder()
    try:
        d.mkdir(parents=True, exist_ok=True)
        if run_id is None:          # 같은 초에 둘이 시작해도 겹치지 않게
            base = "cli-" + time.strftime("%Y%m%d-%H%M%S") + ("-" + re.sub(r"[^\w\-]", "_", name)[:40] if name else "")
            run_id, n = base, 1
            while True:
                try:
                    open(d / f"{run_id}.json", "x").close()
                    break
                except FileExistsError:
                    n += 1
                    run_id = f"{base}-{n}"
    except OSError as e:
        print(f"[history] 작업 기록을 남기지 못함: {e}", file=sys.stderr)
        return None
    CURRENT = Run({"id": run_id, "kind": kind, "out": str(out), "root": str(Path(root).resolve()), "only": only, "name": name,
                   "created": time.time(), "pid": os.getpid(), "status": "running", "analyzed": analyzed})
    CURRENT.save()
    return CURRENT


def run_meta(root: Path, only: str | None, name: str = "", run_id: str | None = None) -> dict:
    """결과 폴더의 run.json 내용. run_id 로 그 폴더의 결과가 어느 회차 것인지 안다"""
    rid = run_id or (CURRENT.id if CURRENT else _given_id() or "cli-" + time.strftime("%Y%m%d-%H%M%S"))
    return {"run_id": rid, "root": str(root), "only": only, "name": name or (CURRENT.rec.get("name") if CURRENT else "") or "cli", "created": time.time()}


def _age(pid: int) -> float | None:
    """이 프로세스가 뜬 지 몇 초인가 (맥·리눅스). ps 의 etime 은 [[일-]시:]분:초. 알 수 없으면 None"""
    try:
        t = subprocess.run(["ps", "-o", "etime=", "-p", str(pid)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5).stdout.strip()
        days, _, rest = t.rpartition("-")
        sec = 0
        for x in rest.split(":"):
            sec = sec * 60 + int(x)
        return int(days or 0) * 86400 + sec
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def _alive(pid: int, created: float) -> bool:
    """그때 시작한 프로세스가 아직 도는가. 번호가 다른 프로그램에 다시 쓰였으면 아니다"""
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except PermissionError:
            pass
        except OSError:
            return False
        old = _age(pid)
        return old is None or time.time() - old <= created + 5
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    k.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    k.GetProcessTimes.argtypes = (wintypes.HANDLE,) + (ctypes.POINTER(wintypes.FILETIME),) * 4
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    h = k.OpenProcess(0x1000, False, pid)           # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    try:
        code, t = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
        if not k.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != 259:        # STILL_ACTIVE
            return False
        if k.GetProcessTimes(h, *(ctypes.byref(x) for x in t)):
            born = ((t[0].dwHighDateTime << 32) + t[0].dwLowDateTime) / 1e7 - 11644473600
            return born <= created + 5
        return True
    finally:
        k.CloseHandle(h)


def _describe(e: dict) -> dict:
    """기록 + 지금 상태. loadable = 결과 파일이 이 회차 것으로 남아 있어 불러올 수 있음"""
    out, st = Path(e["out"]), e.get("status")
    if st == "running" and not _alive(int(e.get("pid") or 0), float(e.get("created") or 0)):
        st = "stopped"
    loadable = False
    if st == "done" and e.get("analyzed"):
        meta = _read(out / "run.json")
        if meta is None or not (out / "candidates.json").exists():
            st = "missing"
        elif (meta.get("run_id") or out.name) != e["id"]:
            st = "overwritten"
        else:
            loadable = True
    return {**e, "state": st, "loadable": loadable}


def entries() -> list[dict]:
    d = folder()
    if not d.is_dir():
        return []
    recs = [r for r in (_read(p) for p in d.glob("*.json")) if r and r.get("id") and r.get("out")]
    return [_describe(r) for r in sorted(recs, key=lambda r: r.get("created") or 0, reverse=True)]


def find(run_id: str) -> dict | None:
    if not re.fullmatch(r"[\w\-]+", run_id or ""):
        return None
    r = _read(folder() / f"{run_id}.json")
    return _describe(r) if r and r.get("id") == run_id and r.get("out") else None


def flat_run(out: Path) -> dict | None:
    """이 기능이 생기기 전에 명령줄로 분석해 결과 폴더 바로 아래에 남은 회차"""
    meta, s = _read(Path(out) / "run.json"), Path(out) / "summary.json"
    if not meta or not s.exists() or not (Path(out) / "candidates.json").exists() or not meta.get("root"):
        return None
    rid = meta.get("run_id") or "cli-" + time.strftime("%Y%m%d-%H%M%S", time.localtime(s.stat().st_mtime))
    return {"id": rid, "kind": "analyze", "out": str(Path(out).resolve()), "root": meta["root"], "only": meta.get("only"), "name": "",
            "created": meta.get("created") or s.stat().st_mtime, "summary": _read(s), "state": "done", "loadable": True}
