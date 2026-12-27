"""조회 조건에 연산자를 끼워 넣을 수 있는 자리만 후보로 나오는가 (libs.py · js-nosql-operator · js-prisma-operator).

  · 몽고DB 는 {"$ne": null}, Prisma 는 {"not": ""} 를 연산자로 읽는다 → 나와야 한다
  · 글인지 확인했거나(typeof · isEmail), 글로 바꿨거나(trim · `${x}`), 연산자 안의 값이거나({ $eq: x }), $ 로 시작하는 이름을 지우고 받으면 → 나오지 않는다
  · 조건을 글로 적는 조회 언어(DQL · Cypher)와 $where 의 코드는 글로 바꾼 값도 위험하다 → 나온다. 수로 바꿨거나 글자를 가렸으면 나오지 않는다
  · Sequelize(5 버전부터) · TypeORM 의 where 칸은 SQL 에 값으로 묶인다 → 나오지 않는다. 글자로 적은 연산자를 다시 켜 두었으면(operatorsAliases) 나온다
  줄 끝 `//= NOSQLI` 가 나와야 할 줄이다. 표본은 이 시험을 위해 지어낸 것이다

  python tests/nosql_test.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]
import tmpdir  # noqa: E402

sys.stdout.reconfigure(encoding="utf-8")


def _pkg(**deps) -> str:
    return json.dumps({"name": "s", "dependencies": {"express": "^4.19.0", **{k.replace("__", "/"): v for k, v in deps.items()}}})


def _seq(opts: str) -> str:
    return """const { Sequelize, DataTypes, Op } = require('sequelize');
const db = new Sequelize(process.env.DB, { %s });
exports.User = db.define('user', { email: DataTypes.STRING, token: DataTypes.STRING });
""" % opts


_LOGIN = """const express = require('express');
const { User } = require('./models');
const app = express();
app.use(express.json());
app.post('/login', async (req, res) => {
  const me = await User.findOne({ where: { email: req.body.email, token: req.body.token } });%s
  res.json(me);
});
app.post('/mail', async (req, res) => {
  const { email } = req.body;
  const me = await User.findOne({ attributes: ['id'], where: { email } });%s
  res.json(me);
});
"""
_MODELS = """const mongoose = require('mongoose');
exports.User = mongoose.model('User', new mongoose.Schema({ email: String, token: String, name: String, meta: {} }));
"""
MARK = "  //= NOSQLI"
KNOWN = "  //= 아직"                                            # 풀어 담은 값을 where 칸에 넣은 것: 이런 저장소가 드물어 찾지 않는다
SRC = {
    "mongo": {"package.json": _pkg(mongoose="^7.0.0", validator="^13.0.0", lodash="^4.0.0"), "models.js": _MODELS, "app.js": """const express = require('express');
const mongoose = require('mongoose');
const validator = require('validator');
const _ = require('lodash');
const { User } = require('./models');
const app = express();
app.use(express.json());
app.post('/a1', async (req, res) => {
  const { token } = req.body;
  if (typeof token !== 'string') return res.sendStatus(400);
  res.json(await User.findOne({ token }));
});
app.post('/a2', async (req, res) => {
  if (typeof req.body.token === 'string') {
    res.json(await User.findOne({ token: req.body.token }));
  } else res.sendStatus(400);
});
app.post('/a3', async (req, res) => {
  res.json(await User.findOne({ token: `${req.body.token}`, name: req.body.name + '' }));
});
app.post('/a4', async (req, res) => {
  const email = req.body.email?.trim().toLowerCase();
  res.json(await User.findOne({ email }));
});
app.post('/a5', async (req, res) => {
  res.json(await User.findOne({ email: { $eq: req.body.email }, _id: { $in: req.body.ids } }));
});
app.post('/a6', async (req, res) => {
  if (!validator.isEmail(req.body.email)) return res.sendStatus(400);
  res.json(await User.findOne({ email: req.body.email }));
});
app.post('/a7', async (req, res) => {
  if (_.isObject(req.body.token)) return res.sendStatus(400);
  res.json(await User.findOne({ token: req.body.token }));
});
app.post('/a8', async (req, res) => {
  const filter = { _id: new mongoose.Types.ObjectId(req.body.id), token: String(req.body.token) };
  res.json(await User.findOne(filter));
});
app.post('/b1', async (req, res) => {
  res.json(await User.findOne({ token: req.body.token }));  //= NOSQLI
});
app.post('/b2', async (req, res) => {
  const { token } = req.body;
  if (!token) return res.sendStatus(400);
  res.json(await User.findOne({ token }));  //= NOSQLI
});
app.post('/b3', async (req, res) => {
  if (typeof req.body.token === 'undefined') return res.sendStatus(400);
  res.json(await User.findOne({ $or: [{ name: 'x' }, { token: req.body.token }] }));  //= NOSQLI
});
app.post('/b4', async (req, res) => {
  const filter = { active: true, ...req.body };
  res.json(await User.findOne(filter));  //= NOSQLI
});
app.post('/b5', async (req, res) => {
  if (typeof req.body.name !== 'string') return res.sendStatus(400);
  res.json(await User.aggregate([{ $match: { token: req.body.token } }, { $limit: 1 }]));  //= NOSQLI
});
app.listen(3000);
"""},
    "washed": {"package.json": _pkg(mongoose="^7.0.0", **{"express-mongo-sanitize": "^2.2.0"}), "models.js": _MODELS, "app.js": """const express = require('express');
const mongoSanitize = require('express-mongo-sanitize');
const { User } = require('./models');
const app = express();
app.use(express.json());
app.use(mongoSanitize({ replaceWith: '_' }));
app.post('/login', async (req, res) => {
  const { token } = req.body;
  res.json(await User.findOne({ token, name: req.body.name }));
});
app.listen(3000);
"""},
    "both": {"package.json": _pkg(sequelize="^6.37.0", mongodb="^6.0.0"), "models.js": _seq("logging: false"), "app.js": _LOGIN % ("", "") + """const { MongoClient } = require('mongodb');
const reviews = new MongoClient(process.env.MONGO).db('shop').collection('reviews');
app.patch('/reviews', async (req, res) => {
  const r = await reviews.updateMany({ _id: req.body.id }, { $set: { message: req.body.message } });  //= NOSQLI
  res.json(r);
});
app.listen(3000);
"""},
    "alias": {"package.json": _pkg(sequelize="^5.22.0", mongodb="^6.0.0"), "models.js": _seq("operatorsAliases: { $gt: Op.gt, $ne: Op.ne }"), "app.js": _LOGIN % (MARK, KNOWN) + "app.listen(3000);\n"},
    "aliasoff": {"package.json": _pkg(sequelize="^5.22.0", mongodb="^6.0.0"), "models.js": _seq("operatorsAliases: false"), "app.js": _LOGIN % ("", "") + "app.listen(3000);\n"},
    "typeorm": {"package.json": _pkg(typeorm="^0.3.20", pg="^8.0.0", redis="^4.0.0", nedb="^1.8.0"), "models.js": """const { DataSource } = require('typeorm');
exports.User = new DataSource({ type: 'postgres', url: process.env.DB }).getRepository('User');
""", "app.js": _LOGIN % ("", "") + "app.listen(3000);\n"},
    "typemongo": {"package.json": _pkg(typeorm="^0.3.20", mongodb="^6.0.0"), "models.js": """const { DataSource } = require('typeorm');
exports.User = new DataSource({ type: 'mongodb', url: process.env.DB }).getMongoRepository('User');
""", "app.js": _LOGIN % (MARK, KNOWN) + "app.listen(3000);\n"},
    "prisma": {"package.json": _pkg(**{"@prisma__client": "^5.0.0"}), "prisma/schema.prisma": """model User {
  id    Int    @id @default(autoincrement())
  email String @unique
  resetToken String?
  name  String
}
""", "app.js": """const express = require('express');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const app = express();
app.use(express.json());
app.post('/reset', async (req, res) => {
  const user = await prisma.user.findFirst({ where: { resetToken: req.body.token } });  //= NOSQLI
  if (!user) return res.sendStatus(404);
  await prisma.user.update({ where: { id: user.id }, data: { name: req.body.name } });
  res.sendStatus(204);
});
app.post('/reset2', async (req, res) => {
  const { token, email } = req.body;
  const user = await prisma.user.findFirst({ where: { email, AND: [{ resetToken: { equals: token } }] }, select: { id: true } });  //= NOSQLI
  res.json(user);
});
app.post('/reset3', async (req, res) => {
  const user = await prisma.user.findFirst({ where: { resetToken: String(req.body.token) } });
  res.json(user);
});
app.post('/reset4', async (req, res) => {
  if (typeof req.body.token !== 'string') return res.sendStatus(400);
  const user = await prisma.user.findFirst({ where: { resetToken: req.body.token } });
  res.json(user);
});
app.get('/search', async (req, res) => {
  const rows = await prisma.user.findMany({ where: { name: { contains: req.query.q } }, select: { id: true, name: true } });
  res.json(rows);
});
app.post('/rename', async (req, res) => {
  await prisma.user.updateMany({ where: { id: 1 }, data: { name: req.body.name } });
  res.sendStatus(204);
});
app.post('/clear', async (req, res) => {
  await prisma.user.deleteMany({ where: { email: req.body.email } });  //= NOSQLI
  res.sendStatus(204);
});
app.post('/one', async (req, res) => {
  res.json(await prisma.user.findUnique({ where: { email: req.body.email } }));
});
app.listen(3000);
"""},
    "texts": {"package.json": _pkg(mongoose="^7.0.0"), "models.js": _MODELS, "app.js": """const express = require('express');
const { User } = require('./models');
const { client, runCypher } = require('./query');
const app = express();
app.use(express.json());
app.get('/logs', async (req, res) => {
  const rows = await client.executeDql(`fetch logs | filter id == "${req.query.id.trim()}"`);  //= NOSQLI
  res.json(rows);
});
app.get('/built', async (req, res) => {
  let dql = `fetch events | filter host == "${String(req.query.host)}"`;
  dql += ' | limit 10';
  const rows = await client.executeDql(dql);  //= NOSQLI
  res.json(rows);
});
app.get('/code', async (req, res) => {
  const rows = await User.find({ name: 'x', $where: `this.email == '${String(req.query.email)}'` });  //= NOSQLI
  res.json(rows);
});
app.get('/beside', async (req, res) => {
  const rows = await User.find({ $where: 'this.a > this.b', name: String(req.query.name) });
  res.json(rows);
});
app.get('/num', async (req, res) => {
  const rows = await client.executeDql(`fetch logs | limit ${parseInt(req.query.n, 10)}`);
  res.json(rows);
});
app.get('/word', async (req, res) => {
  const id = req.query.id;
  if (!/^[a-z0-9]+$/.test(id)) return res.sendStatus(400);
  const rows = await runCypher(`MATCH (n) WHERE n.id = '${id}' RETURN n`);
  res.json(rows);
});
app.get('/node', async (req, res) => {
  const rows = await runCypher(`MATCH (n) WHERE n.id = '${req.query.id}' RETURN n`);  //= NOSQLI
  res.json(rows);
});
app.listen(3000);
""", "query.js": """exports.client = { executeDql: async (q) => fetch('https://logs.example.com/query', { method: 'POST', body: q }) };
exports.runCypher = async (q) => fetch('https://graph.example.com/query', { method: 'POST', body: q });
"""},
    "pytexts": {"requirements.txt": "flask==3.0\npymongo==4.6\n", "app.py": """from flask import Flask, request, jsonify
from pymongo import MongoClient
app = Flask(__name__)
db = MongoClient().shop
@app.route("/code")
def code():
    rows = list(db.users.find({"$where": "this.email == '" + str(request.args["email"]) + "'"}))  //= NOSQLI
    return jsonify(rows)
@app.route("/beside")
def beside():
    rows = list(db.users.find({"$where": "this.a > this.b", "name": str(request.args["name"])}))
    return jsonify(rows)
"""},
    "drizzle": {"package.json": _pkg(**{"drizzle-orm": "^0.30.0"}), "app.js": """const express = require('express');
const { db } = require('./db');
const app = express();
app.use(express.json());
app.post('/x', async (req, res) => {
  res.json(await db.query.users.findFirst({ where: { token: req.body.token } }));
});
app.listen(3000);
"""},
}


def main() -> int:
    td, want = tmpdir.make("ca_nosql_"), set()
    for repo, files in SRC.items():
        for f, text in files.items():
            p = td / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            want |= {(repo, f, n) for n, l in enumerate(text.split("\n"), 1) if l.endswith(MARK)}
            p.write_text(text.replace(MARK, "").replace(KNOWN, ""), encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "out"), "--workers", "2"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-2000:], r.stderr[-2000:])
        return 1
    rows = [c for c in json.loads((td / "out" / "candidates.json").read_text(encoding="utf-8")) if c.get("cat") == "NOSQLI"]
    got = {(c["repo"], c["file"], at["line"]) for c in rows for at in (c, *(c.get("also") or ()))}
    bad = [f"놓침 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    for t in json.loads((td / "out" / "dast_targets_all.json").read_text(encoding="utf-8"))["targets"]:
        said = json.dumps(t, ensure_ascii=False)
        if t["category"] == "NOSQLI" and ('"not"' in said) != ('"repo": "prisma"' in said):
            bad.append(f"보낼 값의 연산자가 그 라이브러리의 것이 아니다: {t['title']} {said[:300]}")
    for b in bad:
        print("FAIL", b)
    print(f"nosql_test {'OK' if not bad else 'FAIL'} (나와야 할 자리 {len(want)}곳, 저장소 {len(SRC)}개)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
