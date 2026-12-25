"""위치를 찍어 추적한 결과가 분석 결과와 같은가 (cli trace, 대시보드 '이 줄 역추적'), 한 후보로 묶인 줄 번호가 남는가.

예전에는 찍은 줄을 분석과 다른 방식으로 추적해서, 같은 줄인데 판정이 다르거나 (MyBatis ${} 는) 결과가 아예 없었다."""
import json
import sys
from pathlib import Path

import tmpdir

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from analyzer.code.run import analyze, trace  # noqa: E402
from analyzer.db import close_db  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "fixture"

SAME = '''from flask import Flask, request
import os
app = Flask(__name__)

@app.route("/run")
def run():
    c = request.args["a"]
    os.system(c)
    c = request.args["b"]
    os.system(c)
    c = request.args["d"]
    os.system("ls " + c)
    return "ok"
'''


def main() -> int:
    bad = 0
    with tmpdir.folder() as td:
        td = Path(td).resolve()
        out = td / "out"
        analyze(FIXTURE, out, 1)
        want: dict = {}
        for f in json.loads((out / "findings.json").read_text(encoding="utf-8")):
            s = f["sink"]
            want.setdefault((s["repo"], s["file"], s["line"]), set()).add(f["verdict"])
        locs = [f"{r}/{f}:{n}" for r, f, n in sorted(want)]
        trace(FIXTURE, out, locs, 1)
        got = json.loads((out / "trace" / "findings.json").read_text(encoding="utf-8"))
        seen = {(r["sink"]["repo"], r["sink"]["file"], r["sink"]["line"]): r["verdict"] for r in got}
        for k, vs in sorted(want.items()):
            if seen.get(k) not in vs:
                bad += 1
                print("FAIL 찍은 줄의 판정이 다름:", k, "분석", sorted(vs), "추적", seen.get(k))
        if not bad:
            print(f"OK 찍은 줄 추적 {len(want)}곳")

        (td / "src" / "app").mkdir(parents=True)
        (td / "src" / "app" / "app.py").write_text(SAME, encoding="utf-8")
        close_db()                      # 결과 폴더를 바꾸기 전에 앞의 DB 파일을 놓아준다
        analyze(td / "src", td / "o2", 1)
        cs = [c for c in json.loads((td / "o2" / "candidates.json").read_text(encoding="utf-8")) if c["type"] == "INJECTION" and c["cat"] == "CMDI"]
        lines = sorted({c["line"] for c in cs} | {a["line"] for c in cs for a in c.get("also") or []})
        text = " ".join(x for c in cs for x in c["flags"])
        if len(cs) != 1 or lines != [8, 10, 12] or not all(str(n) in text for n in lines if n != cs[0]["line"]):
            bad += 1
            print("FAIL 묶인 줄 번호가 남지 않음:", len(cs), lines, text)
        else:
            print("OK 한 후보로 묶여도 줄 번호가 남음")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main() else 0)
