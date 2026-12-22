"""고객에게 영향을 주는 동작의 남용 후보 (analyzer/code/abuse.py).

  잡을 것  : 제한 없는 문자·메일 발송 / 시도 제한 없는 인증번호 확인 / 쿠폰 무제한 사용 / 확인 후 처리하는 쿠폰·이벤트 (동시 요청 중복)
             발송 호출이 안 보여도 경로 이름이 발송·인증 요청인 것 (/sms/token, /fido/request, /e-mail)
  안 잡을 것: 요청 제한 미들웨어가 붙은 발송 / 잠금과 유일 조건 처리가 있는 이벤트 참여 / 관계없는 조회

  python tests/abuse_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {'api/app.js': "const express = require('express');\nconst rateLimit = require('express-rate-limit');\nconst twilio = require('twilio')(process.env.SID, process.env.TOKEN);\nconst app = express();\napp.use(express.json());\nconst otpLimiter = rateLimit({ windowMs: 60000, max: 3 });\n\nasync function sendSms(to, body) {\n  return twilio.messages.create({ to, from: process.env.FROM, body });\n}\n\n// 제한 없음: 누구나 아무 번호로 인증 문자를 반복 발송\napp.post('/auth/send-code', async (req, res) => {\n  const code = String(Math.floor(100000 + Math.random() * 900000));\n  await sendSms(req.body.phone, 'code ' + code);\n  res.json({ ok: true });\n});\n\n// 제한 있음\napp.post('/auth/send-code-limited', otpLimiter, async (req, res) => {\n  await sendSms(req.body.phone, 'code');\n  res.json({ ok: true });\n});\n\n// 인증번호 확인: 시도 횟수 제한 없음\napp.post('/auth/verify', async (req, res) => {\n  const saved = await db.codes.findOne({ phone: req.body.phone });\n  if (saved.code !== req.body.code) return res.status(400).json({ ok: false });\n  res.json({ token: sign(req.body.phone) });\n});\napp.listen(3000);\n", 'api/package.json': '{"name": "api", "dependencies": {"express": "4", "twilio": "4", "express-rate-limit": "7"}}\n',
         'svc/app.py': 'from flask import Flask, request, jsonify\nfrom flask_mail import Mail, Message\nimport requests\n\napp = Flask(__name__)\nmail = Mail(app)\n\n\n@app.route("/invite", methods=["POST"])\ndef invite():\n    msg = Message("You are invited", recipients=[request.json["email"]])\n    mail.send(msg)\n    return jsonify(ok=True)\n\n\n@app.route("/coupon/issue", methods=["POST"])\ndef issue_coupon():\n    user_id = request.json["user_id"]\n    db.execute("INSERT INTO coupons(user_id, amount) VALUES (?, ?)", (user_id, 5000))\n    requests.post("https://sms.example.com/send", json={"to": request.json["phone"], "text": "coupon"})\n    return jsonify(ok=True)\n',
         'svc/requirements.txt': 'flask\n',
         'evt/pom.xml': '<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n',
         'evt/src/main/java/com/x/evt/EventController.java': 'package com.x.evt;\n\nimport org.springframework.web.bind.annotation.*;\nimport org.springframework.transaction.annotation.Transactional;\n\n@RestController\n@RequestMapping("/api/event")\npublic class EventController {\n    private final EntryRepository entryRepository;\n    private final CouponRepository couponRepository;\n    private final PointService pointService;\n\n    public EventController(EntryRepository e, CouponRepository c, PointService p) { entryRepository = e; couponRepository = c; pointService = p; }\n\n    // 트랜잭션은 있지만 잠금·유일 조건이 없어 동시 요청으로 여러 번 참여\n    @PostMapping("/{eventId}/participate")\n    @Transactional\n    public String participate(@PathVariable Long eventId, @AuthenticationPrincipal User user) {\n        if (entryRepository.existsByEventIdAndUserId(eventId, user.getId())) {\n            throw new IllegalStateException("already participated");\n        }\n        entryRepository.save(new Entry(eventId, user.getId()));\n        pointService.give(user.getId(), 1000);\n        return "ok";\n    }\n\n    // 쿠폰 사용 처리 없음: 같은 쿠폰을 계속 적용\n    @PostMapping("/coupon/use")\n    public Order useCoupon(@RequestParam String code, @RequestParam Long orderId, @AuthenticationPrincipal User user) {\n        Coupon c = couponRepository.findByCode(code);\n        Order o = orderRepository.findById(orderId).get();\n        o.setTotal(o.getTotal() - c.getAmount());\n        return orderRepository.save(o);\n    }\n}\n',
         'shop/app.py': 'from flask import Flask, request, jsonify, g\nfrom models import db, Coupon, CouponUse, Order, EventEntry, Event\nfrom auth import login_required\n\napp = Flask(__name__)\n\n\n# 1) 쿠폰 무제한 사용: 사용 여부를 확인하지도 기록하지도 않는다\n@app.route("/orders/<int:order_id>/coupon", methods=["POST"])\n@login_required\ndef apply_coupon(order_id):\n    coupon = Coupon.query.filter_by(code=request.json["code"]).first_or_404()\n    order = Order.query.get_or_404(order_id)\n    order.total = order.total - coupon.amount\n    db.session.commit()\n    return jsonify(total=order.total)\n\n\n# 2) 쿠폰 경쟁 조건: 사용 여부 확인 후 기록 (원자적이지 않음)\n@app.route("/coupons/redeem", methods=["POST"])\n@login_required\ndef redeem():\n    coupon = Coupon.query.filter_by(code=request.json["code"]).first_or_404()\n    used = CouponUse.query.filter_by(coupon_id=coupon.id, user_id=g.user.id).first()\n    if used:\n        return jsonify(error="already used"), 400\n    db.session.add(CouponUse(coupon_id=coupon.id, user_id=g.user.id))\n    g.user.point += coupon.amount\n    db.session.commit()\n    return jsonify(ok=True)\n\n\n# 3) 이벤트 중복 참여: 참여 여부 확인 후 등록 (동시 요청으로 여러 번)\n@app.route("/events/<int:event_id>/join", methods=["POST"])\n@login_required\ndef join_event(event_id):\n    event = Event.query.get_or_404(event_id)\n    if EventEntry.query.filter_by(event_id=event_id, user_id=g.user.id).count() > 0:\n        return jsonify(error="already joined"), 400\n    db.session.add(EventEntry(event_id=event_id, user_id=g.user.id))\n    g.user.point += event.reward\n    db.session.commit()\n    return jsonify(ok=True)\n\n\n# 4) 안전: 잠금 + 유일 조건\n@app.route("/events/<int:event_id>/join_safe", methods=["POST"])\n@login_required\ndef join_event_safe(event_id):\n    event = Event.query.with_for_update().get(event_id)\n    try:\n        db.session.add(EventEntry(event_id=event_id, user_id=g.user.id))\n        db.session.flush()\n    except IntegrityError:\n        db.session.rollback()\n        return jsonify(error="already joined"), 400\n    g.user.point += event.reward\n    db.session.commit()\n    return jsonify(ok=True)\n',
         'shop/requirements.txt': 'flask\nsqlalchemy\n',
         'gw/package.json': '{"name": "gw", "dependencies": {"express": "4"}}\n',
         'gw/app.js': "const express = require('express');\nconst app = express();\nconst svc = require('./svc');\napp.post('/sms/token', async (req, res) => { res.json(await svc.issue(req.body.phone)); });\napp.post('/fido/request', async (req, res) => { res.json(await svc.start(req.body.userId)); });\napp.post('/e-mail', async (req, res) => { res.json(await svc.go(req.body.email)); });\napp.put('/notifications/:id/read', async (req, res) => { res.json(await svc.go(req.params.id)); });\napp.post('/email/templates', async (req, res) => { res.json(await svc.go(req.body.t)); });\napp.post('/chat', async (req, res) => { await prisma.messages.create({ data: req.body }); res.json({}); });\napp.get('/products', async (req, res) => { res.json(await svc.list()); });\napp.listen(3000);\n"}

WANT = {("POST /auth/send-code", "send"), ("POST /invite", "send"), ("POST /coupon/issue", "send"), ("POST /auth/verify", "guess"),
        ("POST /coupon/issue", "unlimited"), ("POST /orders/<int:order_id>/coupon", "unlimited"), ("POST /api/event/coupon/use", "unlimited"),
        ("POST /coupons/redeem", "dup"), ("POST /events/<int:event_id>/join", "dup"), ("POST /api/event/{eventId}/participate", "dup"),
        ("POST /sms/token", "send"), ("POST /fido/request", "send"), ("POST /e-mail", "send")}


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
        low = json.loads((out / "candidates_low.json").read_text(encoding="utf-8")) if (out / "candidates_low.json").exists() else []
    got = {(f"{c['entry']['method']} {c['entry']['path']}", c["facts"]["abuse"]) for c in cands if c.get("type") == "ABUSE"}
    if got != WANT:
        print(f"FAIL 빠짐 {sorted(WANT - got)} / 더 잡힘 {sorted(got - WANT)}")
        return 1
    if any(c.get("type") == "ABUSE" for c in low):
        print("FAIL 남용 후보가 뒤로 미룬 목록에 있다")
        return 1
    print(f"OK 남용 후보 {len(WANT)}건 (제한 있는 발송 · 잠금 있는 참여 · 조회는 제외)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
