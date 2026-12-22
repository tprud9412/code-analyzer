"""같은 파일의 다수가 거치는 검사를 혼자 거치지 않는 위험 호출 (graph._deviant_unguarded_sinks).

라이브러리 코드(진입점 없음)에서도 잡혀야 한다. 검사 함수 이름은 적어 두지 않는다 — 저장소 자신의 다수결에서 얻는다.
  잡을 것 : 세 함수는 값을 저장소의 검사 함수에 거치는데 한 함수만 거치지 않음 (Python: 값을 바꾸는 검사, JS: 예외를 던지는 검사)
  안 잡을 것: 다수가 부르는 것이 로그처럼 값을 바꾸지도 멈추지도 않는 함수 / 검사 함수 자신의 구현 / 함수가 둘뿐인 파일

  python tests/deviant_guard_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NL = chr(10)
FILES = {
    "store/setup.py": "from setuptools import setup" + NL + "setup(name='store')" + NL,
    "store/store/blob.py": '''import os

ROOT = "/var/blobs"


def _resolve(name):
    full = os.path.realpath(os.path.join(ROOT, name))
    if not full.startswith(ROOT + os.sep):
        raise ValueError("outside root")
    return full


def read_blob(name):
    p = _resolve(name)
    with open(p, "rb") as f:
        return f.read()


def write_blob(name, data):
    p = _resolve(name)
    with open(p, "wb") as f:
        f.write(data)


def append_blob(name, data):
    with open(_resolve(name), "ab") as f:
        f.write(data)


def blob_size(name):
    with open(os.path.join(ROOT, name), "rb") as f:
        return len(f.read())
''',
    "store/store/audit.py": '''import os

LOGS = "/var/log/store"


def note(name):
    print("touch", name)


def read_log(name):
    note(name)
    return open(os.path.join(LOGS, name)).read()


def tail_log(name):
    note(name)
    return open(os.path.join(LOGS, name)).read()[-100:]


def head_log(name):
    note(name)
    return open(os.path.join(LOGS, name)).read()[:100]


def size_log(name):
    return len(open(os.path.join(LOGS, name)).read())
''',
    "store/store/pair.py": '''import os


def _chk(name):
    if ".." in name:
        raise ValueError("bad")
    return name


def one(name):
    return open(os.path.join("/d", _chk(name))).read()


def two(name):
    return open(os.path.join("/d", name)).read()
''',
    "files/package.json": '{"name": "files", "main": "lib/files.js"}' + NL,
    "files/lib/files.js": '''const fs = require('fs');
const path = require('path');
const BASE = '/srv/files';

function assertInside(p) {
  if (!path.resolve(p).startsWith(BASE + path.sep)) {
    throw new Error('outside base');
  }
}

function readOne(name) {
  const p = path.join(BASE, name);
  assertInside(p);
  return fs.readFileSync(p);
}

function removeOne(name) {
  const p = path.join(BASE, name);
  assertInside(p);
  fs.unlinkSync(p);
}

function writeOne(name, data) {
  const p = path.join(BASE, name);
  assertInside(p);
  fs.writeFileSync(p, data);
}

function statOne(name) {
  const p = path.join(BASE, name);
  return fs.statSync(p);
}

module.exports = { readOne, removeOne, writeOne, statOne };
''',
}


def main() -> int:
    with tempfile.TemporaryDirectory() as td:
        for rel, text in FILES.items():
            p = Path(td) / "src" / "grp" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            (Path(td) / "src" / "grp" / rel.split("/")[0] / ".git").mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        out = Path(td) / "out"
        r = subprocess.run([sys.executable, "-W", "ignore", str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(out),
                            "--workers", "1"], cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if not (out / "findings.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        finds = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    got = sorted((f["sink"]["file"].split("/")[-1], f.get("fn_label")) for f in finds if f["sink"].get("rule") == "deviant-missing-guard")
    want = [("blob.py", "blob_size"), ("files.js", "statOne")]
    if got != want:
        print(f"FAIL 일탈 위험 호출: {want} 이어야 한다 → {got}")
        print(r.stdout[-6000:])
        return 1
    inc = sorted(c.get("fn") for c in cands if (c.get("facts") or {}).get("rule") == "deviant-missing-guard")
    if inc != ["blob_size", "statOne"]:
        print(f"FAIL 후보 목록에 두 건이 있어야 한다 → {inc}")
        return 1
    print("OK 다수가 거치는 검사를 거치지 않는 위험 호출 (잡을 것 2 · 로그 호출 / 검사 함수 자신 / 함수 둘뿐인 파일은 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
