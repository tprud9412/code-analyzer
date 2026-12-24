"""실행 스크립트 시험: README 에 적힌 대로 쳤을 때 cli.py 가 그 값을 그대로 받는가 (run.sh / run.ps1)"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tmpdir  # noqa: E402

HERE = Path(__file__).resolve().parent.parent
STUB = "import json, sys\nprint(json.dumps(sys.argv[1:]))\n"


def got(cmd: list, cwd: Path) -> list:
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    out = [l for l in r.stdout.splitlines() if l.startswith("[")]
    assert out, f"{cmd[-3:]} → 실행되지 않았다\n{r.stdout}\n{r.stderr}"
    return json.loads(out[-1])


def powershell(d: Path) -> int:
    src = (HERE / "run.ps1").read_text(encoding="utf-8-sig")
    assert src.count(".\\.venv\\Scripts\\python.exe") == 2
    (d / "run.ps1").write_text(src.replace(".\\.venv\\Scripts\\python.exe", f"'{sys.executable}'"), encoding="utf-8-sig")
    run = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(d / "run.ps1")]
    n = 0
    for args, want in (
            ([], ["serve", "--port", "8800"]),
            (["D:\\work\\repos"], ["serve", "--port", "8800", "D:\\work\\repos"]),
            (["-Port", "8900", "D:\\repos"], ["serve", "--port", "8900", "D:\\repos"]),
            (["D:\\업무 자료\\레포", "-Port", "8900"], ["serve", "--port", "8900", "D:\\업무 자료\\레포"]),
            (["--no-token"], ["serve", "--port", "8800", "--no-token"]),
            (["--load", "20261224-101010", "--no-browser"], ["serve", "--port", "8800", "--load", "20261224-101010", "--no-browser"])):
        assert got(run + args, d) == want, (args, got(run + args, d))
        n += 1
    return n


def shell(d: Path) -> int:
    (d / ".venv" / "bin").mkdir(parents=True)
    py = d / ".venv" / "bin" / "python"
    py.write_text(f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n', encoding="utf-8", newline="\n")
    py.chmod(0o755)
    shutil.copy(HERE / "run.sh", d / "run.sh")
    n = 0
    for args in ([], ["/work/repos"], ["--port", "8900", "/work/repos"], ["/업무 자료/레포"], ["--no-token"], ["--load", "20261224-101010"]):
        assert got(["sh", str(d / "run.sh"), *args], d) == ["serve", *args], args
        n += 1
    return n


if __name__ == "__main__":
    d = tmpdir.make("ca-start-")
    (d / "cli.py").write_text(STUB, encoding="utf-8")
    n = powershell(d) if os.name == "nt" else shell(d)
    print(f"start_script_test OK ({n}가지)")
