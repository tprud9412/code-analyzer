"""과탐 두 가지:
  1. 파일 최상위에서 리터럴로만 정해지는 이름(const grepBin = '/usr/bin/grep')을 실행 파일로 넘기는 spawn 은 명령 주입이 아니다.
     요청 값이 명령 문자열로 가는 exec 는 그대로 잡는다.
  2. safe_<무엇>_path 꼴 이름의 검증 함수를 거친 경로는 경로 조작 후보가 아니다. 거치지 않은 쪽은 잡는다.

  python tests/const_validator_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {
    "web/package.json": '{"name": "web", "dependencies": {"express": "4"}}' + chr(10),
    "web/app.js": '''const express = require('express');
const { spawn, exec } = require('child_process');
const app = express();
const grepBin = '/usr/bin/grep';

function runGrep(args) {
  return spawn(grepBin, args, { stdio: 'pipe' });
}

app.get('/grep', function (req, res) {
  runGrep(['-n', String(req.query.q), 'data.txt']);
  res.send('ok');
});

app.get('/run', function (req, res) {
  exec(req.query.cmd, function () { res.send('done'); });
});
''',
    "exp/requirements.txt": "flask" + chr(10),
    "exp/app.py": '''from pathlib import Path
from flask import Flask, request

app = Flask(__name__)
ROOT = Path("/srv/exports")


def _safe_variant_export_path(base, name):
    if not name or name in {".", ".."} or "/" in name:
        raise ValueError("bad name")
    return base / name


@app.route("/export")
def export():
    out = _safe_variant_export_path(ROOT, request.args["name"])
    out.write_text("data", encoding="utf-8")
    return "ok"


@app.route("/export_raw")
def export_raw():
    out = ROOT / request.args["name"]
    out.write_text("data", encoding="utf-8")
    return "ok"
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
        if not (out / "candidates.json").exists():
            print("FAIL 분석 실패:", r.stdout[-400:], r.stderr[-400:])
            return 1
        cands = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
    bad = []
    js = FILES["web/app.js"].split(chr(10))
    cmdi = sorted(js[c["line"] - 1].strip()[:12] for c in cands if c.get("cat") == "CMDI")
    if cmdi != ["exec(req.que"]:
        bad.append(f"명령 주입: exec 한 곳만이어야 한다 → {cmdi}")
    pth = sorted(c.get("fn") for c in cands if c.get("cat") == "PATH")
    if pth != ["export_raw"]:
        bad.append(f"경로 조작: ['export_raw'] 이어야 한다 → {pth}")
    if bad:
        print("FAIL " + " | ".join(bad))
        return 1
    print("OK 상수 실행 파일·검증 함수 이름 (잡을 것 2, 상수 실행 파일 spawn·검증 함수를 거친 경로 2는 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
