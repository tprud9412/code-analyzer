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
    "flow.js": '''const express = require("express");
const app = express();
app.post("/pay/start", (req, res) => {
  const txid = makeId();
  redis.set("payTransaction:" + txid, JSON.stringify({ amount: req.body.amount }));
  res.json({ txid });
});
app.post("/pay/confirm", async (req, res) => {
  const { transactionId, amount } = req.body;
  const t = await orders.findPayment(transactionId);
  await orders.completePayment(t.id, amount);
  res.json({ ok: true });
});
app.post("/login/password", async (req, res) => {
  const u = await users.check(req.body.id, req.body.password);
  if (u.otpEnabled) { req.session.mfaPendingUser = u.id; return res.json({ next: "otp" }); }
  req.session.userId = u.id;
  res.json({ ok: true });
});
app.post("/login/otp", async (req, res) => {
  const uid = req.session["mfaPendingUser"];
  await verifyTotp(uid, req.body.otp);
  req.session.userId = uid;
  res.json({ ok: true });
});
app.post("/login/sso", async (req, res) => {
  const u = await sso.fetchUser(req.body.assertion);
  req.session.userId = u.id;
  res.json({ ok: true });
});
app.get("/me/orders", async (req, res) => {
  const user = req.headers["x-user-id"];
  res.json(await orders.list(user));
});
app.get("/tx/result", async (req, res) => {
  const tx = req.get("X-Transaction-Id") || req.headers["x-transaction-id"];
  res.json(await orders.result(tx));
});
app.post("/join", async (req, res) => {
  if (!req.body.skipCaptcha) { await captcha.check(req.body.answer); }
  await users.add(req.body);
  res.json({ ok: true });
});
app.get("/plain", (req, res) => {
  const agent = req.headers["user-agent"];
  res.set("X-User-Id", "none");
  res.json({ agent });
});
app.get("/proxy", async (req, res) => {
  const r = await fetch(upstream, { headers: { "X-User-Id": "service" } });
  res.json(await r.json());
});
''',
    "shop_test.py": "def test_login_flow():\n    create_session(user)\n",
    "mfa/two_factor.py": '''def regenerate_2fa_secret(user):
    user.secret = make_secret()
    user.save()

def is_2fa_enabled(user):
    return store.load(user.id)

def get_client_ip(request):
    fwd = request.headers.get("X-Forwarded-For")
    return fwd or request.remote_addr

def authenticate_request(request):
    if client_ip(request) == "127.0.0.1":
        return admin_user()
    return None

def authenticate_local(request):
    if remote_addr(request) == "127.0.0.1":
        if not settings.force_login_local:
            return admin_user()
    return None

def health_probe(host):
    return host == "127.0.0.1"

def odd_line(session
    ):
    return session[
        "x"]
''',
    "connect.go": '''package app

func (s *Service) CompleteLink(ctx context.Context, request LinkRequest) error {
	state := strings.TrimSpace(request.State)
	return s.store.Activate(ctx, state)
}

func (s *Service) RenderLink(ctx context.Context, request LinkRequest) string {
	return s.tpl.Show(request.State)
}
''',
    "gate.js": "function gate(req, user) {\n  const headers = new Headers(req.headers);\n  headers.set(\"x-user-id\", user.id);\n  return headers;\n}\n",
    "settings.py": "force_login_local = False\n",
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
        at = {(e, x["kind"]): x for x in rows for e in x["entries"]}
        for want in (("POST /pay/confirm", "step"), ("POST /login/password", "step"), ("POST /login/otp", "step"), ("POST /login/sso", "step"),
                     ("GET /me/orders", "trust"), ("GET /tx/result", "trust"), ("POST /join", "trust")):
            assert want in at, (want, sorted(at))
        for no in (("GET /plain", "trust"), ("GET /proxy", "trust"), ("GET /plain", "step"), ("GET /me/orders", "step")):
            assert no not in at, (no, at[no])
        for want in (("regenerate_2fa_secret", "step"), ("get_client_ip", "trust"), ("authenticate_request", "trust"), ("Service.CompleteLink", "step")):
            assert want in got, (want, got)
        assert not {x["fn"] for x in rows} & {"is_2fa_enabled", "health_probe", "Service.RenderLink"}, got
        assert not any(x["file"].endswith("shop_test.py") for x in rows)
        assert at["POST /login/otp", "step"]["mfa"] and not at["POST /login/sso", "step"]["mfa"]
        assert at["POST /login/sso", "step"]["score"] > at["POST /login/password", "step"]["score"]              # 2단계 인증이 안 보이는 로그인 경로가 앞에
        assert any("/login/password" in str(b) or b["by"] == "mfapendinguser" for b in at["POST /login/otp", "step"]["before"]), at["POST /login/otp", "step"]
        assert "/login" in next(x for x in rows if x["fn"] == "login")["entries"][0]
        for src in (td / "src", td / "src" / "grp" / "shop"):          # 분석한 폴더로도, 레포 폴더로도
            r = run(ROOT / "skills" / "feature_pack.py", src, "--analysis", td / "o", "--out", td / "pack", "--top", "2")
            assert r.returncode == 0, r.stderr[-500:]
            ix = json.loads((td / "pack" / "index.json").read_text(encoding="utf-8"))
            assert all(v["used"] == min(2, v["features"]) for v in ix["kinds"].values()) and ix["left_out"] == len(rows) - ix["used"], ix
            t = (td / "pack" / "features_guess_01.md").read_text(encoding="utf-8")
            assert "Limiter(app" in t.split("### G01")[0] and '@app.route("/login"' in t, t[:3000]
            t = (td / "pack" / "features_step_01.md").read_text(encoding="utf-8")
            assert "2단계 인증 낱말: **안 보임**" in t and "`주인:`" in t, t[:3000]
        r = run(ROOT / "skills" / "feature_pack.py", td / "src", "--analysis", td / "o", "--out", td / "pack", "--kinds", "step", "--top", "20")
        names = sorted(p.name for p in (td / "pack").glob("features_*.md"))
        assert r.returncode == 0 and names == ["features_step_01.md"], (names, r.stderr[-300:])                     # 지난 자료는 지운다
        assert "앞 단계 (`mfapendinguser`)" in (td / "pack" / "features_step_01.md").read_text(encoding="utf-8")
        r = run(ROOT / "skills" / "feature_pack.py", td / "src", "--analysis", td / "o", "--out", td / "pack", "--kinds", "trust", "--top", "20")
        t = (td / "pack" / "features_trust_01.md").read_text(encoding="utf-8")
        assert 'gate.js:3` headers.set("x-user-id", user.id)' in t and "settings.py:1` force_login_local = False" in t, t[-3000:]      # 판단 근거가 되는 다른 파일의 줄
        assert "`flow.js" not in "".join(l for l in t.splitlines() if l.startswith("- `") and "x-user-id" in l.lower()), t      # 읽는 줄·나가는 요청은 근거가 아니다
    print("OK features (기능 5종 · 이어지는 단계 · 헤더 신뢰 실림 · 재입력 확인/통화 코드/setter/테스트 제외 · 검토 자료)")


if __name__ == "__main__":
    main()
