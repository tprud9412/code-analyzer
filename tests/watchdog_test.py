"""오래 걸리는 분석의 위치 기록 (analyzer/code/run.py _watchdog): 프로세스를 죽이지 않고, 돌던 함수 이름을 남긴다."""
import os, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from analyzer.code import run


def busy_place(end):
    n = 0
    while time.time() < end:
        n = (lambda k: k + 1)(n)
    return n


def main():
    os.environ["CA_WATCHDOG_SEC"] = "1"
    with tempfile.TemporaryDirectory() as td:
        w = run._watchdog(Path(td))
        busy_place(time.time() + 3.5)
        run._watchdog_stop(w)
        t = (Path(td) / "hang_trace.txt").read_text(encoding="utf-8")
        assert t.count("== ") >= 3 and "busy_place" in t and "마지막으로 본 위치" in t, t
    os.environ["CA_WATCHDOG_SEC"] = "0"
    assert run._watchdog(Path(".")) is None
    run._watchdog_stop(None)
    assert "faulthandler." not in Path(run.__file__).read_text(encoding="utf-8").replace("faulthandler.dump_traceback_later 는", "")
    print("OK watchdog (오래 걸리는 위치 기록, 프로세스를 죽이지 않음)")


if __name__ == "__main__":
    main()
