"""소스를 고치고 같은 결과 폴더에 다시 분석하면 새 판정이 나오는가 (analyzer/code/ckpt.py graph_signature, run.py source_sig).

중간 저장은 멈춘 분석을 이어서 하려고 둔 것이다. 함수 수와 줄 번호가 그대로인 고침(데코레이터 한 줄 · 조건 한 글자)도 다른 소스로 봐야 한다.
그대로 다시 돌리면 결과도 그대로여야 한다. 표본은 이 시험을 위해 지어낸 것이다.

  python tests/again_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
SRC = """from flask import Flask, request, jsonify, session, abort
from functools import wraps
from models import Order, db
app = Flask(__name__)


def login_required(f):
    @wraps(f)
    def inner(*a, **k):
        if not session.get("uid"):
            abort(401)
        return f(*a, **k)
    return inner


@app.route("/orders/<int:oid>")
@login_required
def show(oid):
    order = Order.query.get(oid)
    if order.user_id != session["uid"]:
        abort(403)
    return jsonify(order.to_dict())


@app.route("/orders/<int:oid>", methods=["DELETE"])
@login_required
def drop(oid):
    order = Order.query.get(oid)
    if order.user_id != session["uid"]:
        abort(403)
    db.session.delete(order)
    db.session.commit()
    return "", 204
"""
# 줄 수도 함수 수도 바뀌지 않는 고침
EDITS = [
    ("주인 확인을 뺀다", 'def drop(oid):\n    order = Order.query.get(oid)\n    if order.user_id != session["uid"]:', "def drop(oid):\n    order = Order.query.get(oid)\n    if order.user_id is None:", {"/orders/<int:oid> DELETE"}),
    ("로그인 확인도 뺀다", "@login_required\ndef drop", "# 나중에 되돌리기\ndef drop", {"/orders/<int:oid> DELETE"}),
]


def main() -> int:
    td, bad = tmpdir.make("ca_again_"), []
    app, out = td / "src" / "shop" / "app.py", td / "o"
    app.parent.mkdir(parents=True)
    (app.parent / "requirements.txt").write_text("flask\n", encoding="utf-8")

    def run() -> tuple[set, str]:
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(out), "--workers", "1"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode or "Traceback" in r.stdout + r.stderr:
            raise SystemExit(r.stdout[-1500:] + r.stderr[-1500:])
        rows = json.loads((out / "candidates.json").read_text(encoding="utf-8"))
        auth = {f"{f['method']}": f["auth"] for f in csv_rows(out / "entries.csv")}
        return {f"{c['entry']['path']} {c['entry']['method']}" for c in rows if c["type"] == "AUTHZ" and c["priority"] != "P3"}, auth.get("DELETE", "")

    text = SRC
    app.write_text(text, encoding="utf-8")
    first, auth = run()
    if first or auth != "REQUIRED":
        bad.append(f"고치기 전: 후보 {first}, 삭제 주소의 인증 {auth}")
    if run() != (first, auth):
        bad.append("그대로 다시 돌렸는데 결과가 다르다")
    for name, a, b, want in EDITS:
        assert text.count(a) == 1, name
        text = text.replace(a, b)
        app.write_text(text, encoding="utf-8")
        got, auth = run()
        if got != want:
            bad.append(f"{name}: 후보 {got} (나와야 할 것 {want})")
        if (auth == "REQUIRED") != ("@login_required\ndef drop" in text):
            bad.append(f"{name}: 삭제 주소의 인증이 {auth}")
    app.write_text(SRC, encoding="utf-8")                    # 되돌리면 처음 결과로 돌아온다
    if run() != (first, "REQUIRED"):
        bad.append("소스를 되돌렸는데 앞의 결과가 남았다")
    print("\n".join(bad))
    print(f"같은 결과 폴더에 {len(EDITS) + 3}번 분석, 틀린 것 {len(bad)}")
    return bool(bad)


def csv_rows(p: Path) -> list:
    import csv
    with open(p, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


if __name__ == "__main__":
    sys.exit(main())
