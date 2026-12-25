"""틀린 횟수를 세어 막는 코드인가, 세기만 하는 코드인가 (analyzer/code/tries.py). 표본은 이 시험을 위해 지어낸 것이다.

  python tests/tries_test.py
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")
from analyzer.code.tries import told

STOPS = [
    "} else if (otp.getCount() == 9) {",
    "if (user.getFailedAttempts() >= MAX_ATTEMPTS) throw new LockedException();",
    "if user.failed_login_attempts > 5:",
    "if (row.fail_cnt >= 5) return res.status(423).end();",
    "if (loginVO.getLoginfailcnt() >= 5) {",
    "$tooMany = OtpTry::where('phone', $phone)->where('tries', '>=', 5)->exists();",
    "OtpCode.objects.filter(phone=phone, attempts__lt=5).first()",
    "const row = await prisma.otp.findFirst({ where: { phone, attempts: { lt: 5 } } });",
    "UPDATE otp SET tries = tries + 1 WHERE phone = ? AND tries < 5",
    "SELECT * FROM otp WHERE phone = :phone AND tries < :maxTries",
    "if (RateLimiter::tooManyAttempts($key, 5)) {",
    "loginAttemptService.checkAttempts(ip);",
    "if (loginAttemptService.isBlocked(request.getRemoteAddr())) {",
    "raise TooManyTries() if record.tries >= settings.OTP_MAX_TRIES else None",
    "if (++attempts > maxAttempts) { lock(user); }",
    "return 5 <= user.wrongPasswordCount;",
    "if (smsLogRepository.countByPhoneAndCreatedAtAfter(phone, since) >= 5) {",
    "if (tries[phone] > 5) return res.sendStatus(429);",
    "n = redis.incr(key)\nif n > 5:\n    abort(429)",
    "Long n = redisTemplate.opsForValue().increment(key);\nif (n != null && n > 10) {",
    "int c = member.getPwErrCnt();\nif (c >= 5) {",
    "if (user.AccessFailedCount >= 5) return Forbid();",
    "if u.FailedAttempts >= maxFailed {",
]
COUNTS = [
    "otp.setCount(otp.getCount() + 1);",
    "user.failed_attempts += 1",
    "tries[phone] = (tries[phone] || 0) + 1;",
    "await redis.incr(`otp:fail:${phone}`);",
    "u.FailCount++",
    "UPDATE member SET login_fail_cnt = login_fail_cnt + 1 WHERE id = ?",
    "if (user.failedAttempts > 0) user.failedAttempts = 0;\nuser.failedAttempts++;",
]
NOTHING = [
    "if (Auth::attempt($credentials)) {",
    "for (int attempt = 0; attempt < 3; attempt++) {",
    "while (retry < 3) {",
    "if (count($parts) != 3) return false;",
    "if (count($segments) == 3) {",
    "if ($result->num_rows == 1) {",
    "if (rows.count() > 0) {",
    "if (error.code === 23505) return res.status(409).end();",
    "if (user == null || !encoder.matches(raw, user.getPassword())) return fail();",
    "if (System.currentTimeMillis() - otp.getSentAt() > 180000) return expired();",
    "loginAttemptRepository.save(new LoginAttempt(ip, false));",
    "const page = req.query.page > 5 ? 5 : req.query.page;",
    "if (code.length < 6) return bad();",
    "errors = errors + 1 if x else errors",
]


def main() -> int:
    bad = []
    for want, rows in (("막는다", STOPS), ("세기만", COUNTS), ("", NOTHING)):
        for s in rows:
            got = told(s.split("\n"))[0]
            if got != want:
                bad.append(f"{want or '상관없다'} 이어야 하는데 {got or '상관없다'}: {s!r}")
    print("\n".join(bad))
    print(f"틀린 횟수를 세어 막는가: {len(STOPS) + len(COUNTS) + len(NOTHING)}개 가운데 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
