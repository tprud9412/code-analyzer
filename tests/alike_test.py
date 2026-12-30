"""이름이 같거나 닮았을 뿐인 자리를 근거로 삼지 않는가. 진짜는 그대로 남는가 (analyzer/code/logic.py, graph.py, outputs.py, candidates.py).

  · 찾아 온 기록의 칸(user.admin)은 요청이 보낸 admin 이 아니다. 묶음에서 꺼낸 것(data.admin)은 보낸 값이다
  · 결제 · 장바구니 화면의 product_id 는 누구의 것인지를 고르는 번호가 아니다. order_id 는 그렇다
  · openai_api_key · country_code · pageNum 은 끝이 key · code · num 이지만 자료의 번호가 아니다. pageId · apiKeyId 는 번호다. code 는 주소가 말해 준다: /me/totp/off 의 code 는 한 번 쓰는 숫자고 /coupon/use 의 code 는 쿠폰 한 장이다
  · 찾아 온 기록 하나를 고치는 user.update({…}) · wallet.updateOne({…}) 는 몽고DB 의 조건이 아니다. 모델에 대고 부르는 Wallet.updateOne(조건, …) 은 조건이다
  · 로그인 토큰에서 꺼낸 이름은 글자로 굳어 있어 연산자가 되지 않는다
  · 원격 호출(GWT-RPC)이 돌려준 HTML 글은 브라우저가 그리지 않는다. 스프링의 @RestController 가 돌려준 글은 그린다
  · 모든 요청 앞에서 도는 함수가 관리자인지 보면 그 주소에는 역할 확인이 있는 것이다
표본은 이 시험을 위해 지어낸 것이다.

  python tests/alike_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
SRC = {
    "node": {
        "package.json": '{"name":"node","dependencies":{"express":"4.19.2","sequelize":"6.0.0","jsonwebtoken":"9.0.0"}}',
        "models.js": "const { Sequelize, DataTypes } = require('sequelize');\nconst db = new Sequelize(process.env.DB);\nexports.User = db.define('User', { name: DataTypes.STRING, admin: DataTypes.BOOLEAN, plan: DataTypes.STRING });\nexports.Order = db.define('Order', { status: DataTypes.STRING, buyer: DataTypes.INTEGER });\n",
        "index.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { User, Order } = require('./models');
const app = express();
app.use(express.json());
const login = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.status(401).end(); }
};
app.post('/staff', login, async (req, res) => {
  const user = await User.findOne({ where: { id: req.user.id } });
  if (!user || !user.admin) return res.status(403).end();
  const data = req.body;
  await User.create({ name: data.name, admin: data.admin });
  res.json({});
});
app.post('/join', async (req, res) => {
  const data = req.body;
  if (data.admin) { //= STATE
    await User.update({ admin: true }, { where: { name: data.name } });
  }
  res.json({});
});
app.post('/checkout', login, async (req, res) => {
  const { product_id, qty } = req.body;
  res.json(await Order.create({ product: product_id, qty: Number(qty), buyer: req.user.id }));
});
app.post('/orders/cancel', login, async (req, res) => {
  const { order_id } = req.body;
  await Order.update({ status: 'cancelled' }, { where: { id: order_id } });
  res.json({});
});
app.post('/plan', login, async (req, res) => {
  const user = await User.findOne({ where: { id: req.user.id } });
  const saved = await user.update({ plan: req.body.plan });
  res.json(saved);
});
app.listen(3000);
""",
    },
    "mongo": {
        "package.json": '{"name":"mongo","dependencies":{"express":"4.19.2","mongoose":"8.0.0","jsonwebtoken":"9.0.0"}}',
        "models/wallet.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('Wallet', new mongoose.Schema({ username: String, balance: Number }));\n",
        "index.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const Wallet = require('./models/wallet');
const app = express();
app.use(express.json());
const login = (req, res, next) => {
  try { req.decoded = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.status(401).end(); }
};
app.get('/wallet', login, async (req, res) => {
  const username = req.decoded.user;
  res.json(await Wallet.findOne({ username }).lean());
});
app.post('/wallet/find', login, async (req, res) => {
  res.json(await Wallet.findOne({ username: req.body.username }).lean()); //= NOSQLI
});
app.post('/wallet/close', login, async (req, res) => {
  const wallet = await Wallet.findOne({ username: String(req.body.username) });
  await wallet.updateOne({ balance: req.body.balance });
  await Wallet.updateOne({ username: req.body.username }, { $set: { balance: 0 } }); //= NOSQLI
  res.json({});
});
app.listen(3000);
""",
    },
    "py": {
        "requirements.txt": "flask\\npymongo\\n",
        "app.py": """from flask import Flask, request, jsonify
from pymongo import MongoClient
app = Flask(__name__)
db = MongoClient().bot


@app.route('/bot/setup', methods=['POST'])
def setup():
    data = request.get_json()
    db.settings.update_one({'name': 'bot'}, {'$set': {'key': str(data['openai_api_key']), 'country': str(data['country_code']), 'page': int(data['pageNum'])}})
    return jsonify(ok=True)


@app.route('/bot/drop', methods=['POST'])
def drop():
    data = request.get_json()
    db.threads.delete_one({'_id': str(data['thread_id'])})
    return jsonify(ok=True)


@app.route('/bot/page/drop', methods=['POST'])
def drop_page():
    data = request.get_json()
    db.pages.delete_one({'_id': str(data['pageId'])})
    db.keys.delete_one({'_id': str(data['apiKeyId'])})
    return jsonify(ok=True)


@app.route('/me/totp/off', methods=['POST'])
def totp_off():
    data = request.get_json()
    return jsonify(ok=db.pending.delete_one({'code': str(data['code'])}).deleted_count > 0)


@app.route('/coupon/use', methods=['POST'])
def use_coupon():
    data = request.get_json()
    return jsonify(ok=db.coupons.delete_one({'code': str(data['code'])}).deleted_count > 0)
""",
    },
    "java": {
        "pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>com.google.gwt</groupId><artifactId>gwt-servlet</artifactId></dependency></dependencies></project>",
        "src/main/java/c/client/HelloService.java": "package c.client;\nimport com.google.gwt.user.client.rpc.RemoteService;\nimport com.google.gwt.user.client.rpc.RemoteServiceRelativePath;\n@RemoteServiceRelativePath(\"hello\")\npublic interface HelloService extends RemoteService {\n    String hello(String name);\n}\n",
        "src/main/java/c/server/HelloServiceImpl.java": "package c.server;\nimport c.client.HelloService;\nimport com.google.gwt.user.server.rpc.RemoteServiceServlet;\npublic class HelloServiceImpl extends RemoteServiceServlet implements HelloService {\n    public String hello(String name) {\n        return \"<b>Hello \" + name + \"</b><br>\";\n    }\n}\n",
        "src/main/java/c/server/HiController.java": "package c.server;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class HiController {\n    @GetMapping(\"/hi\")\n    public String hi(@RequestParam String name) {\n        return \"<b>Hello \" + name + \"</b><br>\"; //= XSS\n    }\n}\n",
    },
    "php": {
        "composer.json": '{"require": {"symfony/framework-bundle": "^6.0", "symfony/security-bundle": "^6.0"}}',
        "src/EventSubscriber/Gate.php": """<?php
namespace App\\EventSubscriber;
use Symfony\\Component\\EventDispatcher\\EventSubscriberInterface;
use Symfony\\Component\\HttpKernel\\Event\\RequestEvent;
use Symfony\\Component\\HttpKernel\\Exception\\AccessDeniedHttpException;
use Symfony\\Component\\HttpKernel\\KernelEvents;
use Symfony\\Bundle\\SecurityBundle\\Security;
class Gate implements EventSubscriberInterface
{
    public function __construct(private Security $security) {}
    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => 'onRequest'];
    }
    public function onRequest(RequestEvent $event): void
    {
        if (!$this->security->isGranted('ROLE_ADMIN')) {
            throw new AccessDeniedHttpException();
        }
    }
}
""",
        "src/Controller/Admin/StaffController.php": """<?php
namespace App\\Controller\\Admin;
use App\\Repository\\StaffRepository;
use Doctrine\\ORM\\EntityManagerInterface;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\JsonResponse;
use Symfony\\Component\\Routing\\Annotation\\Route;
class StaffController extends AbstractController
{
    #[Route('/admin/staff/{id}/drop', methods: ['POST'])]
    public function drop(int $id, StaffRepository $staff, EntityManagerInterface $em): JsonResponse
    {
        $em->remove($staff->find($id));
        $em->flush();
        return new JsonResponse(['ok' => true]);
    }
}
""",
    },
}
KINDS = {"STATE", "NOSQLI", "XSS"}


def main() -> int:
    td, want = Path(tmpdir.make("ca_alike_")), set()
    for repo, files in SRC.items():
        for f, text in files.items():
            p = td / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            want |= {(repo, f, i, l.split("//= ")[1].strip()) for i, l in enumerate(text.split("\n"), 1) if "//= " in l}
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out")], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    rows = json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8"))
    low = json.loads((td / "out" / "candidates_low.json").read_text(encoding="utf-8"))
    got = {(c["repo"], c["file"], a["line"], c["cat"]) for c in rows if c["cat"] in KINDS for a in (c, *(x for x in c.get("also") or () if x.get("file") == c["file"]))}
    bad = [f"놓침 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]

    def about(path: str) -> list:
        return [c for c in rows + low if c["type"] == "AUTHZ" and (c.get("entry") or {}).get("path") == path]

    ids = lambda path: {i for c in about(path) for i in (c.get("facts") or {}).get("id_inputs") or ()}
    for path, one, there in (("/checkout", "product_id", False), ("/orders/cancel", "order_id", True), ("/bot/setup", "openai_api_key", False), ("/bot/setup", "country_code", False), ("/bot/setup", "pageNum", False), ("/bot/drop", "thread_id", True),
                             ("/bot/page/drop", "pageId", True), ("/bot/page/drop", "apiKeyId", True),
                             ("/me/totp/off", "code", False), ("/coupon/use", "code", True)):
        if (one in ids(path)) != there:
            bad.append(f"{path} 의 {one}: 자료의 번호로 {'보지 않았다' if there else '보았다'}")
    if not any(c["cat"] == "NOSQLI" and c["repo"] == "mongo" and c["line"] == 11 for c in low):
        bad.append("로그인 토큰에서 꺼낸 이름으로 찾는 자리가 참고 목록에 없다")
    if any("역할(권한) 검사가 보이지 않음" in f for c in about("/admin/staff/{id}/drop") for f in c["flags"]):
        bad.append("모든 요청 앞에서 관리자인지 보는데 역할 확인이 없다고 적었다")
    for b in bad:
        print("FAIL", b)
    print(f"alike_test {'OK' if not bad else 'FAIL'} (나와야 할 자리 {len(want)}곳, 저장소 {len(SRC)}개)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
