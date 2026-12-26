"""남용 규칙의 함수 단위 판정: 잔액 덮어쓰기 · 쿠폰 사용 횟수 · 주석과 로그 문구는 횟수 제한이 아님 (analyzer/code/abuse.py)."""
import json, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from analyzer.code import abuse as A

n = lambda s: list(enumerate(s.splitlines(), 1))
BAD = "$b = $w->getBalance();\n$new = $b - $amount;\nif ($new < 0) return false;\n$w->setBalance($new);\n$w->save();"
WALLET = """<?php
class Wallet {
    public static function transfer($from, $amount) {
        $w = self::load($from);
        $balance = $w->getBalance();
        $newBalance = $balance - $amount;
        if ($newBalance < 0) { return false; }
        $w->setBalance($newBalance);
        $w->save();
    }
    public static function transferLocked($from, $amount) {
        $w = Wallet::where('id', $from)->lockForUpdate()->first();
        $balance = $w->getBalance();
        $newBalance = $balance - $amount;
        $w->setBalance($newBalance);
        $w->save();
    }
}
class CouponUsage {
    public function complete($order) {
        $coupon = $order->getCoupon();
        $coupon->incrementUsed();
    }
}
"""
APP = """from flask import Flask, request, jsonify
app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    # every login attempt runs bcrypt
    u = find_user(request.json["name"])
    if not verify_password(request.json["password"], u.password):
        log.info("failed login attempt, account not locked")
        return jsonify(error=1), 401
    return jsonify(ok=1)

@app.route("/signin", methods=["POST"])
def signin():
    u = find_user(request.json["name"])
    if u.failed_attempts > 5:
        return jsonify(error=2), 429
    if not verify_password(request.json["password"], u.password):
        return jsonify(error=1), 401
    return jsonify(ok=1)

@app.route("/login2", methods=["POST"])
@limiter.limit(
    "3/minute;5/hour",
    error_message="slow down",
)
def login2():
    if not verify_password(request.json["password"], find_user(request.json["name"]).password):
        return jsonify(error=1), 401
    return jsonify(ok=1)
"""


def main():
    assert A.lost_update(n(BAD))
    for ok in ("$b = $w->getBalance();\nreturn $b - $amount;",                                   # 저장하지 않음
               "$b = $w->getBalance();\n$w->setNote('x');\n$w->save();",                          # 계산하지 않음
               "stock = 10\nnew = stock - 1\nitem.save()",                                        # 상수
               "height = box.height\nleft = height - 3\nitem.save()",                             # 돈·수량이 아님
               "$b = $w->balance;\n$x = $b->format();\n$w->save();",
               "lb = pool.balancer\nx = lb + 1\npool.save()"):
        assert not A.lost_update(n(ok)), ok
    assert "attempt" not in A.code_only(["# login attempt", 'log("login attempt")', "x = 1  # attempt"], strings=False)
    assert "attempt" in A.code_only(["if user.failed_attempts > 3:"], strings=False)
    assert "ratelimiter" not in A.code_only(["use App\\Http\\RateLimiter;", "/* ratelimiter", " x */ y()"])
    assert "https://a/b" in A.code_only(['u = "https://a/b"'])
    with tempfile.TemporaryDirectory() as td:
        for rel, text in (("shop/lib/wallet.php", WALLET), ("api/app.py", APP), ("api/requirements.txt", "flask\n"), ("shop/composer.json", "{}")):
            p = Path(td) / "src/grp" / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(Path(td) / "o"), "--workers", "1"], check=True,
                       capture_output=True)
        rows = json.loads((Path(td) / "o/candidates.json").read_text(encoding="utf-8"))
        got = {(c["fn"], c["facts"]["abuse"]) for c in rows if c["type"] == "ABUSE"}
        race = {(c["fn"], c["facts"].get("rule")) for c in rows if c["type"] == "RACE"}
    assert got == {("CouponUsage.complete", "dup"), ("login", "guess")}, got
    assert race == {("Wallet.transfer", "limit")}, race                                              # 먼저 잠그는 transferLocked 는 아니다
    print("OK abuse_repo (잔액 덮어쓰기 · 쿠폰 사용 횟수 · 주석/로그 문구는 제한이 아님)")


if __name__ == "__main__":
    main()
