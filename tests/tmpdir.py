"""시험용 임시 폴더. 시험이 끝나면 지운다 (git 이 만든 읽기 전용 파일까지). 들여다보려면 CA_KEEP=1 로 남긴다"""
import atexit
import os
import shutil
import stat
import sys
import tempfile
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
            pass                    # 아직 열려 있는 파일 (끝나는 중인 서버의 DB 등)
    shutil.rmtree(d, onerror=writable)


def make(prefix: str, auto: bool = True) -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
    if auto and not os.environ.get("CA_KEEP"):
        atexit.register(remove, d)
    return d
