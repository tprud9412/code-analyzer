"""라우트 앞에 선 미들웨어가 기록의 주인을 확인하는가 (analyzer/code/owners.py · before.py · mounts.py). 표본은 이 시험을 위해 지어낸 것이다.

  /ok/   남의 번호를 적어 보내면 처리 함수에 이르지 못한다. 주인 확인이 없다고 적으면 오탐이다
  /bad/  확인하는 것처럼 생겼지만 남의 것도 지나간다. 막혔다고 여기면 놓치는 것이다

  찾아서 견주기 · 질의에 함께 넣기 · 다른 파일의 함수에 맡기기 · 싣는 함수와 견주는 함수 · 공장 · 감싸기 · 배열로 묶기 · app.param · router.use · route().all()
  Express · Koa · Hono · Fastify, 자바스크립트와 타입스크립트((req as any).user!.id)

  python tests/owners_test.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

PK = '{"name":"%s","dependencies":{%s}}\n'


def pkg(name: str, *deps) -> str:
    return PK % (name, ",".join(f'"{d}":"1"' for d in deps))


SRC: dict[str, dict] = {}
# ---------------------------------------------------------------- 1. Express + mongoose
TREES = """const Tree = require('./tree');
const Helper = require('./helper');
const { mayPrune, slowMayPrune } = require('./rules');
const asyncHandler = require('express-async-handler');

exports.auth = (req, res, next) => { if (!req.session.user) return res.sendStatus(401); req.user = req.session.user; next(); };
exports.compared = async (req, res, next) => {
  const tree = await Tree.findById(req.params.id);
  if (!tree) return res.sendStatus(404);
  if (tree.planter.toString() !== req.user.id) return res.status(403).json({ msg: 'no' });
  next();
};
exports.called = function (req, res, next) {
  Tree.findById(req.params.id, function (err, tree) {
    if (err || !tree) return res.redirect('back');
    if (tree.planter.equals(req.user._id)) { next(); } else { res.redirect('back'); }
  });
};
exports.chained = (req, res, next) => {
  Tree.findOne({ _id: req.params.id, planter: req.user.id }).then((tree) => (tree ? next() : res.sendStatus(404))).catch(next);
};
exports.wrapped = asyncHandler(async (req, res, next) => {
  const tree = await Tree.findById(req.params.id);
  if (!tree || String(tree.planter) !== String(req.user.id)) { res.status(403); throw new Error('no'); }
  next();
});
exports.asked = async (req, res, next) => ((await mayPrune(req.user, req.params.id)) ? next() : res.sendStatus(403));
exports.staff = async (req, res, next) => {
  if (req.user.role === 'admin') return next();
  const tree = await Tree.findById(req.params.id);
  const isPlanter = tree && tree.planter == req.user.id;
  if (!isPlanter) return next(new Error('no'));
  return next();
};
exports.keyed = (Model, key) => async (req, res, next) => {
  const doc = await Model.findById(req.params[key]);
  if (doc.planter != req.user.id) return res.sendStatus(403);
  next();
};
exports.load = async (req, res, next) => { req.tree = await Tree.findById(req.params.id); if (!req.tree) return res.sendStatus(404); next(); };
exports.mine = (req, res, next) => { if (req.tree.planter != req.user.id) return res.sendStatus(403); next(); };
exports.byParam = async (req, res, next, id) => { const tree = await Tree.findById(id); if (!tree) return next(new Error('gone')); req.found = tree; next(); };
exports.found = (req, res, next) => { const ok = req.found && req.found.planter == req.user.id; if (!ok) return res.sendStatus(403); next(); };
exports.self = (req, res, next) => (req.params.userId === req.user.id ? next() : res.sendStatus(403));
exports.helped = [exports.auth, exports.mine];

exports.goesOn = async (req, res, next) => {
  const tree = await Tree.findById(req.params.id);
  if (tree.planter != req.user.id) res.status(403).json({ msg: 'no' });
  next();
};
exports.swallowed = async (req, res, next) => {
  try {
    const tree = await Tree.findById(req.params.id);
    if (tree.planter != req.user.id) throw new Error('no');
  } catch (e) { console.error(e); }
  next();
};
exports.sent = async (req, res, next) => {
  const tree = await Tree.findById(req.params.id);
  if (tree.planter != req.body.planter) return res.sendStatus(403);
  next();
};
exports.noted = async (req, res, next) => {
  const tree = await Tree.findById(req.params.id);
  if (tree.planter != req.user.id) console.warn('other planter', req.user.id);
  req.isPlanter = tree.planter == req.user.id;
  next();
};
exports.onlyOld = async (req, res, next) => {
  const tree = await Tree.findById(req.params.id);
  if (tree.fenced && tree.planter != req.user.id) return res.sendStatus(403);
  next();
};
exports.anyTree = async (req, res, next) => {
  const helper = await Helper.findOne({ user: req.user.id });
  if (!helper) return res.sendStatus(403);
  next();
};
exports.listed = async (req, res, next) => {
  const helpers = await Helper.find({ tree: req.params.id, user: req.user.id });
  if (!helpers) return res.sendStatus(403);
  next();
};
exports.counted = async (req, res, next) => {
  const helpers = await Helper.find({ tree: req.params.id, user: req.user.id });
  if (!helpers.length) return res.sendStatus(403);
  next();
};
exports.unwaited = (req, res, next) => { if (!slowMayPrune(req.user, req.params.id)) return res.sendStatus(403); next(); };
exports.queried = async (req, res, next) => {
  const tree = await Tree.findById(req.query.id);
  if (tree.planter != req.user.id) return res.sendStatus(403);
  next();
};
exports.passed = (req, res, next) => { if (req.query.preview) return next(); return exports.compared(req, res, next); };
exports.fromBody = async (req, res, next) => {
  const tree = await Tree.findById(req.body.treeId);
  if (!tree) return res.sendStatus(404);
  res.locals.tree = tree;
  next();
};
exports.fell = async (req, res, next) => {
  await Tree.findByIdAndDelete(req.params.id);
  next();
};
exports.fellMine = async (req, res, next) => {
  await Tree.deleteOne({ _id: req.params.id, planter: req.user.id });
  next();
};
exports.count = async (req, res, next) => { req.many = await Tree.countDocuments(); next(); };
"""
H = "async (req, res) => { res.json(await Tree.findByIdAndUpdate(req.params.%s, { name: req.body.name })); }"
ROWS = [  # (막히는가, 이름, 앞에 건 것)
    (1, "compared", "auth, t.compared"), (1, "called", "auth, t.called"), (1, "chained", "auth, t.chained"), (1, "wrapped", "auth, t.wrapped"), (1, "asked", "auth, t.asked"), (1, "staff", "auth, t.staff"),
    (1, "keyed", "auth, t.keyed(Tree, 'id')"), (1, "pair", "auth, t.load, t.mine"), (1, "boxed", "[auth, t.compared]"), (1, "helped", "t.load, t.helped"), (1, "spread", "t.load, ...helped"), (1, "counted", "auth, t.counted"),
    (1, "written", "auth, (req, res, next) => t.compared(req, res, next)"),
    (1, "inplace", "auth, async (req, res, next) => {\n  const tree = await Tree.findById(req.params.id);\n  if (!tree || tree.planter != req.user.id) return res.sendStatus(403);\n  next();\n}"),
    (1, "wrapinplace", "auth, asyncHandler(async (req, res, next) => {\n  const tree = await Tree.findById(req.params.id);\n  if (tree.planter != req.user.id) throw new Error('no');\n  next();\n})"),
    (1, "doorway", "(req, res, next) => {\n  const who = req.session.user;\n  if (who == null) { res.redirect('/login'); } else { req.user = who; next(); }\n}, t.compared"),
    (0, "inplace", "auth, async (req, res, next) => {\n  req.tree = await Tree.findById(req.params.id);\n  next();\n}"),
    (0, "load", "auth, t.load"), (0, "goeson", "auth, t.goesOn"), (0, "swallowed", "auth, t.swallowed"), (0, "sent", "auth, t.sent"), (0, "noted", "auth, t.noted"), (0, "onlyold", "auth, t.onlyOld"), (0, "anytree", "auth, t.anyTree"),
    (0, "listed", "auth, t.listed"), (0, "unwaited", "auth, t.unwaited"), (0, "queried", "auth, t.queried"), (0, "passed", "auth, t.passed"), (0, "otherkey", "auth, t.keyed(Tree, 'treeId')"), (0, "either", "auth, anyOf(t.compared, t.load)")]
APP = ("const express = require('express');\nconst asyncHandler = require('express-async-handler');\nconst { anyOf } = require('express-or');\nconst Tree = require('./tree');\nconst t = require('./guards');\nconst { auth, helped } = require('./guards');\nconst app = express();\napp.use(express.json());\n"
       + "".join(f"app.put('/{'ok' if ok else 'bad'}/trees/{p}/:id', {m}, {H % 'id'});\n" for ok, p, m in ROWS)
       + f"""app.route('/ok/trees/all/:id').all(auth, t.compared).put({H % 'id'});
app.param('foundId', t.byParam);
app.put('/ok/trees/param/:foundId', auth, t.found, {H % 'foundId'});
app.put('/bad/trees/param/:foundId', auth, {H % 'foundId'});
app.put('/ok/planters/:userId', auth, t.self, {H % 'userId'});
app.put('/bad/planters/:userId/trees/:id', auth, t.self, {H % 'id'});
const inner = express.Router();
inner.use('/ok/trees/used/:id', auth, t.compared);
inner.put('/ok/trees/used/:id/name', {H % 'id'});
inner.put('/bad/trees/early/:id', auth, {H % 'id'});
inner.use('/bad/trees/early/:id', t.compared);
app.use('/', inner);
// 앞에서 찾아 둔 기록을 돌려주기만 한다
const show = (req, res) => res.json(req.tree);
app.get('/ok/shown/:id', auth, t.load, t.mine, (req, res) => res.json(req.tree));
app.get('/ok/many', auth, t.count, (req, res) => res.json({{ many: req.many }}));
app.get('/bad/shown/:id', auth, t.load, (req, res) => res.json(req.tree));
app.get('/bad/takenout/:id', auth, t.load, (req, res) => {{ const {{ tree }} = req; res.json({{ name: tree.name }}); }});
app.get('/bad/filled/:id', auth, async (req, res, next) => {{
  req.tree = await Tree.findById(req.params.id);
  next();
}}, show);
app.post('/bad/bodied', auth, t.fromBody, (req, res) => res.json(res.locals.tree));
app.delete('/bad/felled/:id', auth, t.fell, (req, res) => res.json({{ ok: true }}));
app.delete('/ok/felled/:id', auth, t.compared, t.fell, (req, res) => res.json({{ ok: true }}));
app.delete('/ok/ownfelled/:id', auth, t.fellMine, (req, res) => res.json({{ ok: true }}));
// 처리 함수 하나를 여러 주소에 건다: 주소마다 다른 함수가 확인하는 것 · 한 주소만 확인하는 것
const rename = {H % 'id'};
const replant = {H % 'id'};
app.put('/ok/both/:id', auth, t.compared, rename);
app.put('/alike/:id', auth, t.counted, rename);
app.put('/bad/half/:id', auth, t.compared, replant);
app.put('/half/:id', auth, replant);
app.listen(1);
""")
SRC["orchard"] = {"package.json": pkg("orchard", "express", "mongoose", "express-async-handler"), "src/guards.js": TREES, "src/app.js": APP,
                  "src/tree.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('Tree', new mongoose.Schema({ name: String, planter: mongoose.Schema.ObjectId, fenced: Boolean }));\n",
                  "src/helper.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('Helper', new mongoose.Schema({ tree: mongoose.Schema.ObjectId, user: mongoose.Schema.ObjectId }));\n",
                  "src/rules.js": """const Tree = require('./tree');
exports.mayPrune = async (user, treeId) => {
  const tree = await Tree.findById(treeId);
  return !!tree && tree.planter == user.id;
};
exports.slowMayPrune = async (user, treeId) => { const tree = await Tree.findById(treeId); return tree.planter == user.id; };
"""}
# ---------------------------------------------------------------- 2. TypeScript 클래스 + pg
SRC["lagoon"] = {
    "package.json": pkg("lagoon", "express", "pg", "jsonwebtoken", "typescript"),
    "src/db.ts": "import { Pool } from 'pg';\nexport const pool = new Pool();\n",
    "src/login.ts": """import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
export const login = (req: Request, res: Response, next: NextFunction) => {
  const token = req.headers.authorization?.slice(7);
  if (!token) return res.sendStatus(401);
  try { (req as any).user = jwt.verify(token, process.env.KEY as string); } catch { return res.sendStatus(401); }
  next();
};
""",
    "src/boats.ts": """import { NextFunction, Request, Response } from 'express';
import jwt from 'jsonwebtoken';
import { pool } from './db';
import { login } from './login';
interface Asked extends Request { user?: { id: string }; boat?: { owner_id: string } }
export class BoatGate {
  owner = async (req: Request, res: Response, next: NextFunction) => {
    const { rows } = await pool.query('SELECT owner_id FROM boats WHERE id = $1', [req.params.id]);
    if (rows.length === 0) return res.sendStatus(404);
    if (rows[0].owner_id !== (req as Asked).user!.id) return res.sendStatus(403);
    next();
  };
  async inQuery(req: Asked, res: Response, next: NextFunction): Promise<void> {
    const found = await pool.query('SELECT 1 FROM boats WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
    if (found.rowCount === 0) { res.sendStatus(403); return; }
    next();
  }
  async own(req: Asked, res: Response, next: NextFunction): Promise<void> {
    const claims = jwt.verify(String(req.headers.authorization), process.env.KEY as string) as { id: string };
    const { rows } = await pool.query('SELECT * FROM boats WHERE id = $1', [req.params.id]);
    const boat = rows[0];
    if (!boat || boat.owner_id !== claims.id) { res.sendStatus(403); return; }
    next();
  }
  async rowsAsked(req: Asked, res: Response, next: NextFunction): Promise<void> {
    const found = await pool.query('SELECT 1 FROM boats WHERE id = $1 AND owner_id = $2', [req.params.id, req.user!.id]);
    if (!found.rows) { res.sendStatus(403); return; }
    next();
  }
  async loaded(req: Asked, res: Response, next: NextFunction): Promise<void> {
    const { rows } = await pool.query('SELECT * FROM boats WHERE id = $1', [req.params.id]);
    if (!rows[0]) { res.sendStatus(404); return; }
    req.boat = rows[0];
    next();
  }
}
export const gate = new BoatGate();
export const ownBoat = [login, gate.inQuery];
export const anyBoat = [login, gate.loaded];
"""}
P = "async (req, res) => { await pool.query('UPDATE boats SET name = $1 WHERE id = $2', [req.body.name, req.params.id]); res.json({}); }"
SRC["lagoon"]["src/app.ts"] = "import express from 'express';\nimport { pool } from './db';\nimport { login } from './login';\nimport { gate, ownBoat, anyBoat } from './boats';\nconst app = express();\napp.use(express.json());\n" + "".join(
    f"app.put('/{'ok' if ok else 'bad'}/boats/{p}/:id', {m}, {P});\n" for ok, p, m in (
        (1, "owner", "login, gate.owner"), (1, "inquery", "login, gate.inQuery"), (1, "claims", "gate.own"), (1, "array", "ownBoat"), (1, "bound", "login, gate.inQuery.bind(gate)"),
        (0, "rows", "login, gate.rowsAsked"), (0, "loaded", "login, gate.loaded"), (0, "array", "anyBoat"))) + "app.listen(1);\n"
# ---------------------------------------------------------------- 3. Fastify: 틀에 달아 둔 함수 · 답을 보내지 않고 끝나면 지나간다
SRC["kiln"] = {
    "package.json": pkg("kiln", "fastify", "fastify-plugin", "@fastify/jwt", "@fastify/auth"),
    "src/gates.js": """const fp = require('fastify-plugin');
module.exports = fp(async function (fastify) {
  fastify.register(require('@fastify/jwt'), { secret: process.env.KEY });
  fastify.register(require('@fastify/auth'));
  fastify.decorate('login', async function (request, reply) { try { await request.jwtVerify(); } catch (err) { reply.send(err); } });
  fastify.decorate('potter', async function (request, reply) {
    const pot = await fastify.db.pot.findOne({ where: { id: request.params.id } });
    if (!pot) return reply.code(404).send();
    if (pot.potterId !== request.user.id) return reply.code(403).send({ message: 'no' });
  });
  fastify.decorate('present', async function (request, reply) {
    const pot = await fastify.db.pot.findOne({ where: { id: request.params.id } });
    if (!pot) return reply.code(404).send();
  });
});
""",
    "src/pots.js": "module.exports = async function (fastify) {\n" + "".join(
        f"  fastify.put('/{'ok' if ok else 'bad'}/pots/{p}/:id', {{ schema: {{ params: {{ type: 'object', properties: {{ id: {{ type: 'string' }} }} }} }}, {m} }}, async (request, reply) => fastify.db.pot.update({{ name: request.body.name }}, {{ where: {{ id: request.params.id }} }}));\n"
        for ok, p, m in ((1, "two", "onRequest: [fastify.login], preHandler: [fastify.potter]"), (1, "one", "preHandler: [fastify.login, fastify.potter]"),
                         (1, "inplace", "onRequest: [fastify.login], preHandler: async (request, reply) => { const pot = await fastify.db.pot.findOne({ where: { id: request.params.id } }); if (!pot || pot.potterId !== request.user.id) return reply.code(403).send(); }"),
                         (1, "together", "preHandler: fastify.auth([fastify.login, fastify.present, fastify.potter], { relation: 'and' })"),
                         (0, "present", "onRequest: [fastify.login], preHandler: [fastify.present]"),
                         (0, "either", "onRequest: [fastify.login], preHandler: fastify.auth([fastify.potter, fastify.present])"))) + "};\n",
    "src/app.js": "const fastify = require('fastify')();\nfastify.register(require('./gates'));\nfastify.register(require('./pots'));\nfastify.listen({ port: 1 });\n"}
# ---------------------------------------------------------------- 4. Koa · Hono
SRC["reef"] = {
    "package.json": pkg("reef", "koa", "@koa/router", "koa-jwt", "sequelize"),
    "db.js": "const { Sequelize, DataTypes } = require('sequelize');\nconst s = new Sequelize(process.env.DB);\nexports.Shell = s.define('Shell', { name: DataTypes.STRING, finderId: DataTypes.INTEGER });\n",
    "app.js": """const Koa = require('koa');
const Router = require('@koa/router');
const jwt = require('koa-jwt');
const { Shell } = require('./db');
const app = new Koa();
const router = new Router();
app.use(jwt({ secret: process.env.KEY }));
router.param('shellId', async (id, ctx, next) => { ctx.state.shell = await Shell.findByPk(id); if (!ctx.state.shell) return (ctx.status = 404); return next(); });
const thrown = async (ctx, next) => { if (ctx.state.shell.finderId !== ctx.state.user.id) ctx.throw(403); await next(); };
const asserted = async (ctx, next) => { ctx.assert(ctx.state.shell.finderId === ctx.state.user.id, 403); await next(); };
const statusOnly = async (ctx, next) => { if (ctx.state.shell.finderId !== ctx.state.user.id) ctx.status = 403; await next(); };
""" + "".join(f"router.put('/{'ok' if ok else 'bad'}/shells/{p}/:shellId', {m}async (ctx) => {{ ctx.body = await Shell.update({{ name: ctx.request.body.name }}, {{ where: {{ id: ctx.params.shellId }} }}); }});\n"
              for ok, p, m in ((1, "thrown", "thrown, "), (1, "asserted", "asserted, "), (0, "status", "statusOnly, "), (0, "loaded", ""))) + "app.use(router.routes());\napp.listen(1);\n"}
SRC["tide"] = {
    "package.json": pkg("tide", "hono", "drizzle-orm"),
    "src/schema.ts": "import { pgTable, text } from 'drizzle-orm/pg-core';\nexport const logs = pgTable('logs', { id: text('id').primaryKey(), userId: text('user_id').notNull(), body: text('body') });\nexport const readers = pgTable('readers', { logId: text('log_id'), userId: text('user_id') });\n",
    "src/db.ts": "import { drizzle } from 'drizzle-orm/node-postgres';\nimport * as schema from './schema';\nexport const db = drizzle(process.env.DB!, { schema });\n",
    "src/gates.ts": """import { createMiddleware } from 'hono/factory';
import { HTTPException } from 'hono/http-exception';
import { and, eq } from 'drizzle-orm';
import { verify } from 'hono/jwt';
import { db } from './db';
import { logs, readers } from './schema';
type Env = { Variables: { user: { id: string } } };
export const login = createMiddleware<Env>(async (c, next) => {
  const token = c.req.header('Authorization');
  if (!token) throw new HTTPException(401);
  const claims = await verify(token, process.env.KEY!);
  c.set('user', { id: claims.sub as string });
  await next();
});
export const ownLog = createMiddleware<Env>(async (c, next) => {
  const [log] = await db.select().from(logs).where(eq(logs.id, c.req.param('id')!)).limit(1);
  if (!log) throw new HTTPException(404);
  if (log.userId !== c.get('user').id) throw new HTTPException(403);
  await next();
});
export const rowsOf = createMiddleware<Env>(async (c, next) => {
  const rows = await db.select().from(readers).where(and(eq(readers.logId, c.req.param('id')!), eq(readers.userId, c.get('user').id)));
  if (!rows) return c.json({ error: 'no' }, 403);
  await next();
});
export const someReader = createMiddleware<Env>(async (c, next) => {
  const reader = await db.query.readers.findFirst({ where: eq(readers.userId, c.get('user').id) });
  if (!reader) return c.json({ error: 'no' }, 403);
  await next();
});
"""}
C = "async (c) => { const { body } = await c.req.json(); await db.update(logs).set({ body }).where(eq(logs.id, c.req.param('id'))); return c.json({}); }"
SRC["tide"]["src/index.ts"] = "import { Hono } from 'hono';\nimport { eq } from 'drizzle-orm';\nimport { db } from './db';\nimport { logs } from './schema';\nimport { login, ownLog, rowsOf, someReader } from './gates';\nconst app = new Hono();\napp.use('*', login);\n" + "".join(
    f"app.put('/{'ok' if ok else 'bad'}/logs/{p}/:id', {m}{C});\n" for ok, p, m in ((1, "own", "ownLog, "), (0, "rows", "rowsOf, "), (0, "some", "someReader, "), (0, "none", ""))) + "export default app;\n"
# ---------------------------------------------------------------- 5. 타입스크립트 ESM: './doors.js' 라고 적은 것은 doors.ts 다
SRC["quarry"] = {
    "package.json": '{"name":"quarry","type":"module","dependencies":{"express":"5","@prisma/client":"6","knex":"3","pg":"8"}}\n',
    "tsconfig.json": '{"compilerOptions":{"module":"NodeNext","strict":true}}\n',
    "src/db.ts": "import { PrismaClient } from '@prisma/client';\nimport Knex from 'knex';\nimport { Pool } from 'pg';\nexport const prisma = new PrismaClient();\nexport const knex = Knex({ client: 'pg' });\nexport const pool = new Pool();\n",
    "src/rules.ts": """import { prisma } from './db.js';
export async function mayCarve(userId: string, stoneId: string) {
  const stone = await prisma.stone.findUnique({ where: { id: stoneId } });
  if (!stone) return { ok: false, found: false };
  if (stone.ownerId === userId) return { ok: true, found: true };
  return { ok: false, found: true };
}
export async function whyNot(userId: string, stoneId: string): Promise<string | null> {
  const stone = await prisma.stone.findUnique({ where: { id: stoneId } });
  if (!stone) return 'gone';
  if (stone.ownerId !== userId) return 'not yours';
  return null;
}
""",
    "src/doors.ts": """import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { knex, pool, prisma } from './db.js';
import { mayCarve, whyNot } from './rules.js';

const SAFE = ['GET', 'HEAD'];
const BOTH = 'SELECT 1 FROM stones WHERE id = $1 AND (owner_id = $2 OR chief_id = $2)';
const EITHER = 'SELECT 1 FROM stones WHERE id = $1 OR owner_id = $2';

export const login: RequestHandler = (req, res, next) => { if (!req.session.user) return res.sendStatus(401); req.user = req.session.user; next(); };
export const ownerOrChief: RequestHandler = async (req, res, next) => {
  const stone = await prisma.stone.findFirst({ where: { id: req.params.id, OR: [{ ownerId: req.user.id }, { site: { chiefId: req.user.id } }] } });
  return stone ? next() : res.sendStatus(404);
};
export const idOrOwner: RequestHandler = async (req, res, next) => {
  const mine = { OR: [{ id: req.params.id }, { ownerId: req.user.id }] };
  const stone = await prisma.stone.findFirst({ where: mine });
  if (!stone) return res.sendStatus(404);
  next();
};
export const ownerOrOpen: RequestHandler = async (req, res, next) => {
  const stone = await prisma.stone.findFirst({ where: { id: req.params.id, OR: [{ ownerId: req.user.id }, { open: true }] } });
  if (!stone) return res.sendStatus(404);
  next();
};
export const askedBoth: RequestHandler = async (req, res, next) => {
  const args = [req.params.id, req.user.id];
  const { rowCount } = await pool.query(BOTH, args);
  if (!rowCount) return res.sendStatus(403);
  next();
};
export const askedEither: RequestHandler = async (req, res, next) => {
  const { rowCount } = await pool.query('SELECT 1 FROM stones WHERE id = $1 OR owner_id = $2', [req.params.id, req.user.id]);
  if (!rowCount) return res.sendStatus(403);
  next();
};
export const askedKept: RequestHandler = async (req, res, next) => {
  const { rows } = await pool.query(EITHER, [req.params.id, req.user.id]);
  if (!rows.length) return res.sendStatus(403);
  next();
};
export const decided: RequestHandler = async (req, res, next) => {
  const verdict = await mayCarve(req.user.id, req.params.id);
  if (!verdict.ok) return res.sendStatus(403);
  next();
};
export const decidedOut: RequestHandler = async (req, res, next) => {
  const { ok } = await mayCarve(req.user.id, req.params.id);
  if (!ok) return res.sendStatus(403);
  next();
};
export const decidedWhole: RequestHandler = async (req, res, next) => {
  const verdict = await mayCarve(req.user.id, req.params.id);
  if (!verdict) return res.sendStatus(403);
  next();
};
export const decidedFound: RequestHandler = async (req, res, next) => {
  const verdict = await mayCarve(req.user.id, req.params.id);
  if (!verdict.found) return res.sendStatus(403);
  next();
};
export const problem: RequestHandler = async (req, res, next) => {
  const why = await whyNot(req.user.id, req.params.id);
  if (why) return res.status(403).send(why);
  next();
};
export const seatFirst: RequestHandler = async (req, res, next) => {
  const seat = await knex('seats').where({ stone_id: req.params.id, user_id: req.user.id }).first();
  if (!seat) return res.sendStatus(403);
  next();
};
export const seatRows: RequestHandler = async (req, res, next) => {
  const seat = await knex('seats').where({ stone_id: req.params.id, user_id: req.user.id });
  if (!seat) return res.sendStatus(403);
  next();
};
export const seatCounted: RequestHandler = async (req, res, next) => {
  const seat = await knex('seats').where({ stone_id: req.params.id, user_id: req.user.id });
  if (seat.length === 0) return res.sendStatus(403);
  next();
};
export const handed: RequestHandler = (req, res, next) => {
  prisma.stone.findFirst({ where: { id: req.params.id, ownerId: req.user.id } }).then((stone) => next(stone ? undefined : new Error('gone'))).catch(next);
};
export const handedAny: RequestHandler = (req, res, next) => {
  prisma.stone.findFirst({ where: { id: req.params.id } }).then((stone) => next(stone ? undefined : new Error('gone'))).catch(next);
};
export const whenWriting: RequestHandler = async (req, res, next) => {
  if (['PUT', 'PATCH'].includes(req.method)) {
    const stone = await prisma.stone.findUnique({ where: { id: req.params.id } });
    if (stone?.ownerId !== req.user.id) return res.sendStatus(403);
  }
  next();
};
export const unlessSafe: RequestHandler = async (req, res, next) => {
  if (SAFE.includes(req.method)) return next();
  const stone = await prisma.stone.findUnique({ where: { id: req.params.id } });
  if (stone?.ownerId !== req.user.id) return res.sendStatus(403);
  next();
};
export const whenDeleting: RequestHandler = async (req, res, next) => {
  if (req.method === 'DELETE') {
    const stone = await prisma.stone.findUnique({ where: { id: req.params.id } });
    if (stone?.ownerId !== req.user.id) return res.sendStatus(403);
  }
  next();
};
export const ownerBy = (pick: (req: Request) => string): RequestHandler => async (req, res, next) => {
  const stone = await prisma.stone.findUnique({ where: { id: pick(req) } });
  if (stone?.ownerId !== req.user.id) return res.sendStatus(403);
  next();
};
export const allMine: RequestHandler = async (req, res, next) => {
  const ids = req.body.ids;
  const mine = await prisma.stone.count({ where: { id: { in: ids }, ownerId: req.user.id } });
  if (mine !== ids.length) return res.sendStatus(403);
  next();
};
export const firstMine: RequestHandler = async (req, res, next) => {
  const stone = await prisma.stone.findUnique({ where: { id: req.body.ids[0] } });
  if (stone?.ownerId !== req.user.id) return res.sendStatus(403);
  next();
};
export const headMine: RequestHandler = async (req, res, next) => {
  const [head] = req.body.ids;
  const stone = await prisma.stone.findUnique({ where: { id: head } });
  if (stone?.ownerId !== req.user.id) return res.sendStatus(403);
  next();
};
export const digger: RequestHandler = async (req, res, next) => {
  const where = { siteId: req.params.siteId, userId: req.user.id };
  const digs = await prisma.digger.findFirst({ where });
  if (!digs) return res.sendStatus(403);
  next();
};
export const stoneInSite: RequestHandler = async (req, res, next) => {
  const stone = await prisma.stone.findFirst({ where: { id: req.params.stoneId, siteId: req.params.siteId } });
  if (!stone) return res.sendStatus(404);
  next();
};
export class StoneDoor {
  constructor(private readonly slot: string) {}
  open = async (req: Request, res: Response, next: NextFunction) => {
    const id = req.params[this.slot];
    if (!id) return next();
    const stone = await prisma.stone.findUnique({ where: { id } });
    if (stone?.ownerId !== req.user.id && req.user.role !== 'admin') return res.sendStatus(403);
    next();
  };
}
""",
    "src/stones.ts": "import { Router } from 'express';\nimport { prisma } from './db.js';\nimport * as d from './doors.js';\nimport { StoneDoor, digger, login, stoneInSite } from './doors.js';\nconst door = new StoneDoor('stoneId');\nexport const stones = Router();\nstones.use(login);\n" + "".join(
        f"stones.{v}('/{'ok' if ok else 'bad'}/{p}/:{i}', {m}, async (req, res) => {{ res.json(await prisma.stone.{'findUnique' if v == 'get' else 'update'}({{ where: {{ id: req.params.{i} }}{'' if v == 'get' else ', data: { name: req.body.name }'} }})); }});\n"
        for ok, v, p, i, m in (
            (1, "put", "eitherperson", "id", "d.ownerOrChief"), (0, "put", "eitherkey", "id", "d.idOrOwner"), (0, "put", "eitheropen", "id", "d.ownerOrOpen"), (1, "put", "sqlboth", "id", "d.askedBoth"), (0, "put", "sqleither", "id", "d.askedEither"), (0, "put", "sqlkept", "id", "d.askedKept"),
            (1, "put", "decided", "id", "d.decided"), (1, "put", "decidedout", "id", "d.decidedOut"), (0, "put", "decidedwhole", "id", "d.decidedWhole"), (0, "put", "decidedfound", "id", "d.decidedFound"), (1, "put", "problem", "id", "d.problem"),
            (1, "put", "seatfirst", "id", "d.seatFirst"), (0, "put", "seatrows", "id", "d.seatRows"), (1, "put", "seatcounted", "id", "d.seatCounted"), (1, "put", "handed", "id", "d.handed"), (0, "put", "handedany", "id", "d.handedAny"),
            (1, "put", "whenwriting", "id", "d.whenWriting"), (0, "get", "whenwriting", "id", "d.whenWriting"), (1, "put", "unlesssafe", "id", "d.unlessSafe"), (0, "get", "unlesssafe", "id", "d.unlessSafe"), (0, "put", "whendeleting", "id", "d.whenDeleting"),
            (1, "put", "picked", "id", "d.ownerBy((req) => req.params.id)"), (1, "put", "door", "stoneId", "door.open"), (0, "put", "doorother", "id", "door.open"))) + "".join(
        f"stones.post('/{'ok' if ok else 'bad'}/{p}', d.{m}, async (req, res) => {{ res.json(await prisma.stone.deleteMany({{ where: {{ id: {{ in: req.body.ids }} }} }})); }});\n" for ok, p, m in ((1, "allmine", "allMine"), (0, "firstmine", "firstMine"), (0, "headmine", "headMine"))) + """
const list = async (req, res) => { res.json(await prisma.stone.findMany({ where: { siteId: req.params.siteId } })); };
const carve = async (req, res) => { res.json(await prisma.stone.update({ where: { id: req.params.stoneId }, data: { name: req.body.name } })); };
stones.put('/ok/sites/:siteId/stones/:stoneId', digger, stoneInSite, carve);
stones.patch('/bad/sites/:siteId/stones/:stoneId', digger, async (req, res) => { res.json(await prisma.stone.update({ where: { id: req.params.stoneId }, data: { note: req.body.note } })); });
stones.put('/bad/pickedother/:id', d.ownerBy((req) => String(req.query.id)), async (req, res) => {
  const stone = await prisma.stone.update({ where: { id: req.params.id }, data: { name: req.body.name } });
  res.json(stone);
});
export const near = Router();
near.use('/:siteId', digger);
near.get('/:siteId/stones', list);
export const far = Router();
far.use(digger);
far.get('/:siteId/tools', async (req, res) => { res.json(await prisma.tool.findMany({ where: { siteId: req.params.siteId } })); });
export const merged = Router({ mergeParams: true });
merged.use(digger);
merged.get('/maps', async (req, res) => { res.json(await prisma.map.findMany({ where: { siteId: req.params.siteId } })); });
""",
    "src/app.ts": "import express from 'express';\nimport { login } from './doors.js';\nimport { far, merged, near, stones } from './stones.js';\nconst app = express();\napp.use(express.json());\napp.use('/api', stones);\napp.use('/api/ok/near', login, near);\napp.use('/api/bad/far', login, far);\napp.use('/api/ok/merged/:siteId', login, merged);\napp.listen(1);\n"}

# 형제 라우터 여섯 가운데 넷은 붙이는 줄이나 라우트에, 하나(piers)는 파일 안에서 router.use(requireAuth) 로 건다. 아무것도 없는 것은 buoys 뿐이다
SRC["harbor"] = {"package.json": '{"name": "harbor", "dependencies": {"express": "4", "jsonwebtoken": "9", "@prisma/client": "5"}}', "src/auth.js": """const jwt = require('jsonwebtoken');
exports.requireAuth = (req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); } catch (e) { return res.sendStatus(401); }
  next();
};
""", "src/app.js": "const express = require('express');\nconst { requireAuth } = require('./auth');\nconst app = express();\napp.use(express.json());\n" + "".join(
    f"app.use('/{x}', {'requireAuth, ' if x in ('cranes', 'ships', 'locks') else ''}require('./{x}'));\n" for x in ("piers", "cranes", "ships", "locks", "crews", "buoys")) + "app.listen(1);\n"}
SRC["harbor"].update({f"src/{x}.js": f"""const express = require('express');
const {{ PrismaClient }} = require('@prisma/client');
const {{ requireAuth }} = require('./auth');
const router = express.Router();
const prisma = new PrismaClient();
{'router.use(requireAuth);' if x == 'piers' else ''}
router.post('/', {'requireAuth, ' if x == 'crews' else ''}async (req, res) => {{ res.json(await prisma.{x}.create({{ data: {{ name: req.body.name }} }})); }});
module.exports = router;
""" for x in ("piers", "cranes", "ships", "locks", "crews", "buoys")})
SAID = ("IDOR 후보", "소유자 비교는 보이지 않음", "번호가 다르다", "같은 자료(")


def main() -> int:
    bad = []
    with tempfile.TemporaryDirectory(prefix="ca_owners_") as d:
        root, out = Path(d) / "src", Path(d) / "out"
        for repo, files in SRC.items():
            for f, t in files.items():
                p = root / repo / f
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(t, encoding="utf-8")
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(root), "--out", str(out), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                           env={**os.environ, "PYTHONIOENCODING": "utf-8", "CA_NO_HISTORY": "1"})
        if r.returncode:
            print(r.stdout[-1500:], r.stderr[-1500:])
            return 1
        rows = [c for f in ("candidates", "candidates_low", "authz_inventory") for c in json.loads((out / f"{f}.json").read_text(encoding="utf-8")) if c["type"] == "AUTHZ"]
    seen, full = {}, {c["entry"]["path"] for c in rows}
    bad += [f"앞에 붙는 주소를 잃었다: {p}" for p in ("/api/ok/near/:siteId/stones", "/api/bad/far/:siteId/tools", "/api/ok/merged/:siteId/maps", "/api/ok/problem/:id") if p not in full]
    lone = {(c["repo"].split("/")[-1], c["entry"]["path"].strip("/")) for c in rows if any("같은 부모 라우터" in x for x in c["flags"])}
    bad += [] if lone == {("harbor", "buoys")} else [f"형제 라우터와 달리 확인이 없는 것은 buoys 뿐인데 {sorted(lone)} 라고 했다"]
    for c in rows:
        path, said = c["entry"]["path"].removeprefix("/api"), " ".join(c["flags"])
        if c["entry"].get("method") == "USE" or "/ok/" not in path and "/bad/" not in path:
            continue
        seen[path] = seen.get(path, False) or any(w in said for w in SAID)
        if "인증 미확인" in said or "인증 없음" in said:
            bad.append(f"{path}: 로그인을 확인하는데 없다고 했다: {said[:160]}")
    want = {p for files in SRC.values() for t in files.values() for w in ("'/ok/", "'/bad/") for x in t.split(w)[1:] if (p := w.strip("'") + x.split("'")[0]) and not p.endswith(("used/:id",))}
    bad += [f"빠진 주소: {p}" for p in sorted(want - set(seen))]
    bad += [f"{p}: 앞에서 막는데 후보로 올렸다" if hit else f"{p}: 남의 것도 지나가는데 놓쳤다" for p, hit in sorted(seen.items()) if hit != p.startswith("/bad/")]
    bad += units()
    print("\n".join(bad))
    print(f"앞에 선 주인 확인: 막히는 주소 {sum(p.startswith('/ok/') for p in seen)}개 · 지나가는 주소 {sum(p.startswith('/bad/') for p in seen)}개와 낱개 확인 가운데 틀린 것 {len(bad)}")
    return bool(bad)


def units() -> list:
    from analyzer.code.bangs import fixed
    from analyzer.code.before import _picks
    from analyzer.code.reqread import uncast
    bad = []
    for text, want in (("(req as any).user.id", "req.user.id"), ("(req as AuthRequest).user!.id", "req.user!.id"), ("(<any>req).user", "req.user"), ("foo(req as any).id", "foo(req as any).id"), ("CAST(id as text)", "CAST(id as text)"),
                       ("foreach ($items as $item)", "foreach ($items as $item)"), ("((req as any).user as User).id", "req.user.id")):
        if uncast(text) != want:
            bad.append(f"형 바꾸기 {text!r}: {uncast(text)!r} ≠ {want!r}")
    for text, want in (("if (a.b !== req.user!.id) {}", "if (a.b !== req.user.id) {}"), ("const s = 'wow!.x'; f(x![0]!.y);", "const s = 'wow!.x'; f(x[0].y);"), ("let q!: string; if (!a!.b()) {}", "let q!: string; if (!a.b()) {}"), ("a != b", "a != b")):
        if fixed(text.encode(), "typescript").decode() != want:
            bad.append(f"느낌표 {text!r}: {fixed(text.encode(), 'typescript').decode()!r} ≠ {want!r}")
    for text, want in (("some(a, b)", True), ("lock.unless({ path: ['/x'] })", True), ("fastify.auth([a, b])", True), ("fastify.auth([a, b], { relation: 'and' })", False), ("asyncHandler(own)", False), ("isOwner", False), ("(req, res, next) => some(req)", False)):
        if _picks(text) != want:
            bad.append(f"고르는 것인가 {text!r}: {_picks(text)}")
    return bad


if __name__ == "__main__":
    sys.exit(main())
