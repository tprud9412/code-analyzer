"""시험용 임시 폴더. 시험이 끝나면 지운다 (git 이 만든 읽기 전용 파일까지). 들여다보려면 CA_KEEP=1 로 남긴다"""
import atexit
import contextlib
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path


def remove(d: Path) -> None:
    db = sys.modules.get("analyzer.db")
    if db:
        db.close_db()               # 같은 프로세스에서 연 DB 파일은 닫아야 지워진다

    def writable(fn, p, _e):
        try:
            os.chmod(p, stat.S_IWRITE)
            fn(p)
        except OSError:
            pass                    # 아직 열려 있는 파일
    for _ in range(20):                 # 끝나는 중인 자식 프로세스가 아직 파일을 쥐고 있을 수 있다
        shutil.rmtree(d, onerror=writable)
        if not d.exists():
            break
        time.sleep(0.25)


def make(prefix: str, auto: bool = True) -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
    if auto and not os.environ.get("CA_KEEP"):
        atexit.register(remove, d)
    return d


@contextlib.contextmanager
def folder(prefix: str = "ca_t_"):
    """with 로 쓰는 임시 폴더. tempfile.TemporaryDirectory 는 이 프로세스가 연 DB 파일이 있으면 지우지 못하고 남긴다"""
    d = make(prefix, auto=False)
    try:
        yield str(d)
    finally:
        if not os.environ.get("CA_KEEP"):
            remove(d)
