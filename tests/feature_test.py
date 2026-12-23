"""남용 기능 목록(analyzer/code/features.py)과 검토 자료(skills/feature_pack.py): 진짜 기능은 실리고 닮은 것은 빠지는가."""
import json, os, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
FILES = {
    "app.py": '''from flask import Flask, request
from limits import limiter
from svc import check_password, mailer
from repo import coupon_repo, wallet_repo
app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    u = find_user(request.form["id"])
    if not check_password(u.pw_hash, request.form["password"]):
        return "no", 401
    return "ok"

@app.route("/mfa", methods=["POST"])
def confirm_mfa():
    saved = load_code(request.form["id"])
    if request.form["otp"] != saved.otp:
        return "no", 401
    return "ok"

@app.route("/invite", methods=["POST"])
def invite():
    mailer.send_mail(request.form["to"], "hi")
    return "ok"

@app.route("/pay", methods=["POST"])
def pay():
    w = wallet_repo.get(request.form["id"])
    balance = w.balance
    if balance < 10:
        return "no", 400
    w.balance = balance - 10
    w.save()
    return "ok"

@app.route("/coupon", methods=["POST"])
def take():
    old = coupon_repo.find_by_user(request.form["id"])
    if old:
        return "no", 400
    coupon_repo.add(request.form["id"])
    return "ok"

@app.route("/signup", methods=["POST"])
def signup():
    if request.form["password"] != request.form["password_confirm"]:
        return "다름", 400
    return "ok"

@app.route("/price")
def price():
    if request.args["currency_code"] != shop.currency_code:
        return "no", 400
    return "ok"

def set_balance(self, v):
    self.balance = v
''',
    "limits.py": "from flask_limiter import Limiter\nlimiter = Limiter(app, default_limits=['5/minute'])\n",
    "contest/join.py": "from repo import entry_repo\ndef join_contest(u):\n    old = entry_repo.find_by_user(u)\n    if old:\n        return None\n    entry_repo.add(u)\n",
    "tests/test_app.py": "def test_login():\n    if not check_password(a, password):\n        raise E\n",
}


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for n, t in FILES.items():
            p = td / "src" / "grp" / "shop" / n
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(t, encoding="utf-8")
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        run = lambda *a: subprocess.run([sys.executable, "-W", "ignore", *map(str, a)], capture_output=True, text=True, encoding="utf-8", env=env)
        r = run(ROOT / "cli.py", "analyze", td / "src", "--out", td / "o", "--workers", "1")
        assert r.returncode == 0, r.stderr[-500:]
        rows = json.loads((td / "o" / "ai" / "features.json").read_text(encoding="utf-8"))
        got = {(x["fn"], x["kind"]) for x in rows}
        for want in (("login", "guess"), ("confirm_mfa", "guess"), ("invite", "send"), ("pay", "once"), ("take", "once"), ("join_contest", "once")):
            assert want in got, (want, got)
        assert not {x["fn"] for x in rows} & {"signup", "price", "set_balance", "test_login"}, got
        assert "/login" in next(x for x in rows if x["fn"] == "login")["entries"][0]
        for src in (td / "src", td / "src" / "grp" / "shop"):          # 분석한 폴더로도, 레포 폴더로도
            r = run(ROOT / "skills" / "feature_pack.py", src, "--analysis", td / "o", "--out", td / "pack", "--top", "4")
            assert r.returncode == 0, r.stderr[-500:]
            t = (td / "pack" / "features_01.md").read_text(encoding="utf-8")
            ix = json.loads((td / "pack" / "index.json").read_text(encoding="utf-8"))
            assert ix["used"] == 4 and ix["left_out"] == len(rows) - 4, ix
            assert "Limiter(app" in t.split("### F01")[0] and '@app.route("/login"' in t, t[:3000]
    print("OK features (기능 5종 실림 · 재입력 확인/통화 코드/setter/테스트 제외 · 검토 자료)")


if __name__ == "__main__":
    main()
