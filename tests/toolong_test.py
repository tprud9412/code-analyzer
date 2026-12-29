"""끝나지 않는 일이 하나 있어도 그것만 그만두고 나머지를 이어서 하는가 (common.within).

  python tests/toolong_test.py
"""
from __future__ import annotations

import sys
import tempfile
import threading
import time
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8")
from analyzer import common  # noqa: E402
from analyzer.code import extract, rulebase  # noqa: E402


def stuck():
    """끝나지 않으면서 중간에 오류를 삼키는 일"""
    while True:
        try:
            sum(range(1000))
        except Exception:
            pass


def limited(sec: float, f) -> tuple:
    t = time.time()
    try:
        with common.within(sec):
            f()
        return False, time.time() - t
    except common.TooLong:
        return True, time.time() - t


def clock() -> None:
    cut, took = limited(1, stuck)
    assert cut and took < 20, (cut, took)
    assert not limited(5, lambda: time.sleep(0.05))[0]
    got = []
    th = threading.Thread(target=lambda: got.append(limited(1, stuck)[0]))          # 대시보드의 분석은 다른 스레드에서 돈다
    th.start()
    th.join()
    assert got == [True] and not common._due, (got, common._due)
    # 막 끝난 일에 뒤늦게 온 알림이 밖으로 새어 나오지 않는가: 끝나는 때와 알리는 때를 겹친다
    sleep, now = common.time.sleep, common.time.process_time
    common.time.sleep, common.time.process_time = (lambda _s: None), time.perf_counter
    n, end, step = 0, time.time() + 4, sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        while time.time() < end:
            limited(0.0003, lambda: sum(range(12_000)))
            n += len([i for i in range(50)]) // 50
    finally:
        common.time.sleep, common.time.process_time = sleep, now
        sys.setswitchinterval(step)
    assert n > 500, n


def files() -> None:
    """파일 하나를 읽다가 끝나지 않으면: 라우터를 따라가는 일을 빼고 다시 읽고, 그래도 안 되면 사각지대에 적는다"""
    run, extract.SLOW = extract.FileExtractor.run, 1
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        for n in ("half", "never", "fine"):
            (d / f"{n}.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
        extract.FileExtractor.run = lambda self: stuck() if "never" in self.rel or "half" in self.rel and not self.plain else run(self)
        try:
            skipped: dict = {}
            got = {n: extract.extract_file("r", d, d / f"{n}.py", skipped) for n in ("half", "never", "fine")}
        finally:
            extract.FileExtractor.run, extract.SLOW = run, 120
    assert got["half"] and got["fine"] and got["never"] is None, got
    assert skipped == {"일부만 읽음(너무 오래 걸려 그만둠)": ["half.py"], "파싱 실패(너무 오래 걸려 그만둠)": ["never.py"]}, skipped


def rules() -> None:
    """규칙 하나가 함수 하나에서 끝나지 않으면: 그 규칙은 그 함수만 건너뛰고, 다른 규칙과 다른 함수는 그대로 본다"""
    seen, was = [], rulebase.SLOW

    class One:
        def __init__(self, *_):
            pass

        def first(self): ...

        def skip(self, _fn):
            return False

        def text(self, fid):
            return fid

        def look(self, fid, _fn, _low):
            if fid == "b" and type(self) is One:
                stuck()
            seen.append((type(self).__name__, fid))

        def last(self):
            return [type(self).__name__]

    class Two(One):
        pass
    rulebase.SLOW, had = 1, len(common.FAULTS)
    try:
        out = rulebase.sweep(types.SimpleNamespace(g=types.SimpleNamespace(funcs={k: {"repo": "r", "file": f"{k}.py", "line": 3} for k in "abc"})), {}, [One, Two])
    finally:
        rulebase.SLOW = was
    bad = common.FAULTS[had:]
    del common.FAULTS[had:]
    assert out == ["One", "Two"] and seen == [("One", "a"), ("Two", "a"), ("Two", "b"), ("One", "c"), ("Two", "c")], seen
    assert len(bad) == 1 and bad[0].startswith("One: TooLong 너무 오래 걸려 그만둠") and bad[0].endswith("r/b.py:3"), bad


if __name__ == "__main__":
    clock()
    files()
    rules()
    print("toolong_test OK")
