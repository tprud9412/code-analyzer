"""passby_test.py 가 함께 돌리는 표본: 주인을 견주는 모양이 갖춰져 있는데도 지나가는 처리 함수와, 꼭 닮았지만 막히는 것. 이 시험을 위해 지어낸 것이다.
답을 적는 법은 passby_test.py 의 첫머리와 같다."""

WHY = {"안 던짐": "던지지 않아서", "삼킴": "적어 두기만 하고", "안 기다림": "기다리지", "답하고 옴": "아니라고 답하고 돌아와도", "and": "파이썬의 and", "두 번": "두 번 불러서", "덧붙임": "붙이지 않을 수 있다",
       "하나만": "하나만 자기 것이어도", "목록": "하나라도 자기 것이면", "캐시": "담아 두어서(캐시)", "콜백": "콜백만 벗어나고", "안 넘김": "넘기지 않아서", "채움": "채워 넣은 뒤에", "덮어씀": "다른 사람을 담고 나서", "읽기 권한": "읽을 수 있는지만", "답 안 봄": "그 답을 보지 않는다", "버림": "담지 않고 버려서", "옮기고 확인": "먼저 바꿔 넣고 나서", "모임 역할": "자기 모임에서 맡은 역할"}

SRC = {
    "late-teams": {
        "package.json": '{"name": "teams", "dependencies": {"express": "4", "drizzle-orm": "0.30", "jsonwebtoken": "9"}}\n',
        "src/db.js": """const { drizzle } = require("drizzle-orm/node-postgres");
const { pgTable, text } = require("drizzle-orm/pg-core");
exports.members = pgTable("members", { userId: text("user_id"), orgId: text("org_id"), role: text("role"), sites: text("sites").array() });
exports.sites = pgTable("sites", { id: text("id"), orgId: text("org_id"), name: text("name") });
exports.db = drizzle(process.env.DATABASE_URL, { schema: exports });
""",
        "src/access.js": """const { and, eq } = require("drizzle-orm");
const { db, members, sites } = require("./db");
const seatOf = async (userId, orgId) => {
  const seat = await db.query.members.findFirst({ where: and(eq(members.userId, userId), eq(members.orgId, orgId)) });
  if (!seat) throw new Error("not a member");
  return seat;
};
exports.checkSite = async (session, siteId) => {
  const member = await seatOf(session.user.id, session.activeOrgId);
  if (member.role !== "owner" && member.role !== "admin") {
    if (!member.sites.includes(siteId)) {
      throw new Error("no access to this site");
    }
  }
};
exports.checkSiteEarly = async (session, siteId) => {
  const member = await seatOf(session.user.id, session.activeOrgId);
  if (member.role === "owner") return;
  if (!member.sites.includes(siteId)) throw new Error("no access to this site");
};
exports.checkSiteThere = async (session, siteId) => {
  const site = await db.query.sites.findFirst({ where: eq(sites.id, siteId) });
  const member = await seatOf(session.user.id, site.orgId);
  if (member.role !== "owner" && member.role !== "admin") {
    if (!member.sites.includes(siteId)) {
      throw new Error("no access to this site");
    }
  }
};
exports.checkSiteStaff = async (user, siteId) => {
  if (user.role === "admin") return;
  const site = await db.query.sites.findFirst({ where: eq(sites.id, siteId) });
  if (site.ownerId !== user.id) throw new Error("no access to this site");
};
""",
        "src/app.js": """const express = require("express");
const jwt = require("jsonwebtoken");
const { and, eq } = require("drizzle-orm");
const { db, sites } = require("./db");
const { checkSite, checkSiteEarly, checkSiteThere, checkSiteStaff } = require("./access");
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try { req.session = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.sendStatus(401); }
});

// 열림 DELETE /a/sites/:siteId [모임 역할] 다른 조직의 owner 도 지나간다
app.delete("/a/sites/:siteId", async (req, res) => {
  await checkSite(req.session, req.params.siteId);
  await db.delete(sites).where(eq(sites.id, req.params.siteId));
  res.sendStatus(204);
});

// 열림 DELETE /b/sites/:siteId [모임 역할] 먼저 돌려보내는 꼴
app.delete("/b/sites/:siteId", async (req, res) => {
  await checkSiteEarly(req.session, req.params.siteId);
  await db.delete(sites).where(eq(sites.id, req.params.siteId));
  res.sendStatus(204);
});

// 막힘 DELETE /c/sites/:siteId 그 기록의 조직에서 맡은 역할이다
app.delete("/c/sites/:siteId", async (req, res) => {
  await checkSiteThere(req.session, req.params.siteId);
  await db.delete(sites).where(eq(sites.id, req.params.siteId));
  res.sendStatus(204);
});

// 막힘 DELETE /d/sites/:siteId 조직도 따로 견준다
app.delete("/d/sites/:siteId", async (req, res) => {
  await checkSite(req.session, req.params.siteId);
  const site = await db.query.sites.findFirst({ where: eq(sites.id, req.params.siteId) });
  if (site.orgId !== req.session.activeOrgId) return res.sendStatus(403);
  await db.delete(sites).where(eq(sites.id, req.params.siteId));
  res.sendStatus(204);
});

// 열림 PUT /f/sites/:siteId 누가 고쳤는지 적어 둘 뿐이다
app.put("/f/sites/:siteId", async (req, res) => {
  await db.update(sites).set({ name: req.body.name, editedBy: req.session.user.id }).where(eq(sites.id, req.params.siteId));
  res.sendStatus(204);
});

// 막힘 PUT /g/sites/:siteId 고친 사람도 적고 조건도 붙인다
app.put("/g/sites/:siteId", async (req, res) => {
  await db.update(sites).set({ name: req.body.name, editedBy: req.session.user.id }).where(and(eq(sites.id, req.params.siteId), eq(sites.ownerId, req.session.user.id)));
  res.sendStatus(204);
});

// 막힘 DELETE /e/sites/:siteId 서비스 전체의 관리자다
app.delete("/e/sites/:siteId", async (req, res) => {
  await checkSiteStaff(req.session.user, req.params.siteId);
  await db.delete(sites).where(eq(sites.id, req.params.siteId));
  res.sendStatus(204);
});

app.listen(3000);
""",
    },
    "late-express": {
        "package.json": '{"name": "notes", "dependencies": {"express": "4", "mongoose": "8", "@prisma/client": "6"}}\n',
        "src/search.js": '''const { db } = require("./db");
exports.mine = (me) => db.query.papers.findMany({
  where: (paper, { eq }) => eq(paper.ownerId, me.id),
});
''',
        "src/rename.js": '''const { eq, and } = require("drizzle-orm");
const { db, papers } = require("./db");
exports.renameNote = async (id, input) => {
  await db.update(papers).set({ title: input.title, ownerId: input.ownerId }).where(eq(papers.id, id));
};
exports.renameOwn = async (id, me, title) => {
  await db.update(papers).set({ title }).where(and(eq(papers.id, id), eq(papers.ownerId, me)));
};
''',
        "src/params.js": '''exports.intParam = (req, name) => {
  const n = Number.parseInt(req.params[name], 10);
  if (Number.isNaN(n)) throw new Error("bad " + name);
  return n;
};
''',
        "src/auth.js": '''const jwt = require("jsonwebtoken");
exports.auth = (req, res, next) => {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  if (!token) return res.sendStatus(401);
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); } catch (e) { return res.sendStatus(401); }
  next();
};
''',
        "src/access.js": '''const { Note } = require("./models");
const logger = require("./logger");

async function assertOwner(noteId, userId) {
  const note = await Note.findById(noteId);
  if (!note || note.ownerId !== userId) {
    const err = new Error("not found");
    err.status = 404;
    throw err;
  }
  return note;
}

function denyOthers(req, res, note) {
  if (note.ownerId !== req.user.id) {
    logger.warn("blocked", { user: req.user.id });
    res.status(403).json({ error: "not yours" });
  }
}

async function loadFor(noteId, viewer) {
  const note = await Note.findById(noteId);
  if (viewer && note.ownerId !== viewer.id) throw new Error("not found");
  return note;
}

module.exports = { assertOwner, denyOthers, loadFor };
''',
        "src/logger.js": "module.exports = { info: (...a) => console.log(...a), warn: (...a) => console.warn(...a) };\n",
        "src/models.js": '''const mongoose = require("mongoose");
const Note = mongoose.model("Note", new mongoose.Schema({ ownerId: String, text: String, tags: [String] }));
const Member = mongoose.model("Member", new mongoose.Schema({ teamId: String, userId: String }));
const Team = mongoose.model("Team", new mongoose.Schema({ name: String, members: [{ userId: String }] }));
module.exports = { Note, Member, Team };
''',
        "src/app.js": '''const express = require("express");
const { auth } = require("./auth");
const { intParam } = require("./params");
const { assertOwner, denyOthers, loadFor } = require("./access");
const { Note, Member, Team } = require("./models");
const { renameNote, renameOwn } = require("./rename");
const logger = require("./logger");
const app = express();
app.use(express.json());
app.use(auth);

// 열림 GET /a/notes/:noteId 번호를 읽어 주는 도우미로 꺼낸다
app.get("/a/notes/:noteId", async (req, res) => {
  const id = intParam(req, "noteId");
  const note = await Note.findOne({ _id: id });
  logger.info("read", { user: req.user.id });
  res.json(note);
});

// 막힘 GET /b/notes/:noteId
app.get("/b/notes/:noteId", async (req, res) => {
  const id = intParam(req, "noteId");
  const note = await Note.findOne({ _id: id, ownerId: req.user.id });
  res.json(note);
});

// 열림 DELETE /c/notes/:id [삼킴] 던진 것을 잡아 적기만 한다
app.delete("/c/notes/:id", async (req, res) => {
  try {
    await assertOwner(req.params.id, req.user.id);
  } catch (err) {
    logger.warn("owner check failed", err);
  }
  await Note.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});

// 막힘 DELETE /d/notes/:id 잡아서 답하고 끝낸다
app.delete("/d/notes/:id", async (req, res) => {
  try {
    await assertOwner(req.params.id, req.user.id);
  } catch (err) {
    logger.warn("owner check failed", err);
    return res.sendStatus(404);
  }
  await Note.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});

// 열림 DELETE /e/notes/:id [안 기다림] await 이 없다
app.delete("/e/notes/:id", async (req, res) => {
  assertOwner(req.params.id, req.user.id);
  await Note.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});

// 막힘 DELETE /f/notes/:id
app.delete("/f/notes/:id", async (req, res) => {
  await assertOwner(req.params.id, req.user.id);
  await Note.deleteOne({ _id: req.params.id });
  res.sendStatus(204);
});

// 열림 DELETE /g/notes/:id [답하고 옴] 도우미가 답하고 돌아온다
app.delete("/g/notes/:id", async (req, res) => {
  const note = await Note.findById(req.params.id);
  denyOthers(req, res, note);
  await note.deleteOne();
  res.end();
});

// 막힘 DELETE /h/notes/:id 이미 답했는지 본다
app.delete("/h/notes/:id", async (req, res) => {
  const note = await Note.findById(req.params.id);
  denyOthers(req, res, note);
  if (res.headersSent) return;
  await note.deleteOne();
  res.end();
});

// 열림 PUT /i/notes/:id [다른 번호] 본문에 적어 보낸 주인만 견준다
app.put("/i/notes/:id", async (req, res) => {
  if (req.body.ownerId !== req.user.id) return res.sendStatus(403);
  await Note.updateOne({ _id: req.params.id }, { $set: { text: req.body.text } });
  res.sendStatus(204);
});

// 막힘 GET /j/users/:userId/notes 주소의 사람이 나인지 본다
app.get("/j/users/:userId/notes", async (req, res) => {
  if (req.params.userId !== req.user.id) return res.sendStatus(403);
  res.json(await Note.find({ ownerId: req.params.userId }));
});

// 막힘 PUT /k/notes/:id 본문의 주인을 견주고, 그 주인의 것만 고친다
app.put("/k/notes/:id", async (req, res) => {
  if (req.body.ownerId !== req.user.id) return res.sendStatus(403);
  await Note.updateOne({ _id: req.params.id, ownerId: req.body.ownerId }, { $set: { text: req.body.text } });
  res.sendStatus(204);
});

// 열림 POST /l/notes/remove [목록] 하나만 내 것이면 모두 지운다
app.post("/l/notes/remove", async (req, res) => {
  const notes = await Note.find({ _id: { $in: req.body.noteIds } });
  if (!notes.some((n) => n.ownerId === req.user.id)) return res.sendStatus(403);
  await Note.deleteMany({ _id: { $in: req.body.noteIds } });
  res.sendStatus(204);
});

// 막힘 POST /m/notes/remove 모두 내 것이어야 한다
app.post("/m/notes/remove", async (req, res) => {
  const notes = await Note.find({ _id: { $in: req.body.noteIds } });
  if (!notes.every((n) => n.ownerId === req.user.id)) return res.sendStatus(403);
  await Note.deleteMany({ _id: { $in: req.body.noteIds } });
  res.sendStatus(204);
});

// 막힘 POST /n/notes/remove 남의 것이 하나라도 있으면 막는다
app.post("/n/notes/remove", async (req, res) => {
  const notes = await Note.find({ _id: { $in: req.body.noteIds } });
  if (notes.some((n) => n.ownerId !== req.user.id)) return res.sendStatus(403);
  await Note.deleteMany({ _id: { $in: req.body.noteIds } });
  res.sendStatus(204);
});

// 막힘 GET /o/teams/:teamId 모임에 든 사람인지 본다
app.get("/o/teams/:teamId", async (req, res) => {
  const team = await Team.findById(req.params.teamId);
  if (!team.members.some((m) => m.userId === req.user.id)) return res.sendStatus(403);
  res.json(team);
});

// 막힘 GET /p/teams/:teamId 모임에 든 사람들을 따로 찾아 본다
app.get("/p/teams/:teamId", async (req, res) => {
  const members = await Member.find({ teamId: req.params.teamId });
  if (!members.some((m) => m.userId === req.user.id)) return res.sendStatus(403);
  res.json(await Team.findById(req.params.teamId));
});

// 열림 POST /q/notes/remove [콜백] return 이 콜백만 벗어난다
app.post("/q/notes/remove", async (req, res) => {
  const notes = await Note.find({ _id: { $in: req.body.noteIds } });
  notes.forEach((n) => {
    if (n.ownerId !== req.user.id) {
      return res.sendStatus(403);
    }
  });
  await Note.deleteMany({ _id: { $in: req.body.noteIds } });
  res.sendStatus(204);
});

// 막힘 POST /r/notes/remove 돌아가며 보다가 함수를 끝낸다
app.post("/r/notes/remove", async (req, res) => {
  const notes = await Note.find({ _id: { $in: req.body.noteIds } });
  for (const n of notes) {
    if (n.ownerId !== req.user.id) {
      return res.sendStatus(403);
    }
  }
  await Note.deleteMany({ _id: { $in: req.body.noteIds } });
  res.sendStatus(204);
});

// 막힘 POST /s/notes/remove 콜백 안에서 내 것만 지운다
app.post("/s/notes/remove", async (req, res) => {
  const notes = await Note.find({ _id: { $in: req.body.noteIds } });
  notes.forEach((n) => {
    if (n.ownerId !== req.user.id) return;
    n.deleteOne();
  });
  res.sendStatus(204);
});

// 열림 GET /t/notes/:id [안 넘김] 보는 사람을 넘기지 않는다
app.get("/t/notes/:id", async (req, res) => {
  const note = await loadFor(req.params.id);
  logger.info("read", { user: req.user.id });
  res.json(note);
});

// 막힘 GET /u/notes/:id 보는 사람을 넘긴다
app.get("/u/notes/:id", async (req, res) => {
  res.json(await loadFor(req.params.id, req.user));
});

// 열림 PATCH /v/notes/:id [채움] 보낸 것을 모두 채운 뒤에 견준다
app.patch("/v/notes/:id", async (req, res) => {
  const note = await Note.findById(req.params.id);
  Object.assign(note, req.body);
  if (note.ownerId !== req.user.id) return res.sendStatus(403);
  await note.save();
  res.json(note);
});

// 막힘 PATCH /w/notes/:id 견준 뒤에 채운다
app.patch("/w/notes/:id", async (req, res) => {
  const note = await Note.findById(req.params.id);
  if (note.ownerId !== req.user.id) return res.sendStatus(403);
  Object.assign(note, { text: req.body.text });
  await note.save();
  res.json(note);
});

// 막힘 PATCH /x/notes/:id 고른 칸만 채운 뒤에 견준다
app.patch("/x/notes/:id", async (req, res) => {
  const note = await Note.findById(req.params.id);
  Object.assign(note, { text: req.body.text });
  if (note.ownerId !== req.user.id) return res.sendStatus(403);
  await note.save();
  res.json(note);
});

// 막힘 POST /y/teams/:teamId/notes 새로 적을 뿐이다
app.post("/y/teams/:teamId/notes", async (req, res) => {
  if (req.body.ownerId !== req.user.id) return res.sendStatus(403);
  res.json(await Note.create({ ownerId: req.body.ownerId, text: req.body.text }));
});

// 열림 POST /z/notes/copy [하나만] 두 쪽지 가운데 하나만 내 것이어도 된다
app.post("/z/notes/copy", async (req, res) => {
  const from = await Note.findById(req.body.fromNoteId);
  const to = await Note.findById(req.body.toNoteId);
  if (from.ownerId !== req.user.id && to.ownerId !== req.user.id) return res.sendStatus(403);
  to.text = from.text;
  await to.save();
  res.json(to);
});

// 막힘 POST /z2/notes/copy 둘 다 내 것이어야 한다
app.post("/z2/notes/copy", async (req, res) => {
  const from = await Note.findById(req.body.fromNoteId);
  const to = await Note.findById(req.body.toNoteId);
  if (from.ownerId !== req.user.id || to.ownerId !== req.user.id) return res.sendStatus(403);
  to.text = from.text;
  await to.save();
  res.json(to);
});

// 열림 PUT /z3/notes/:id 로그인한 사람은 저장할 값에만 들어간다. 이어 부른 where 는 search.js 에 적은 where 가 아니다
app.put("/z3/notes/:id", async (req, res) => {
  await renameNote(req.params.id, { ...req.body, ownerId: req.user.id });
  res.sendStatus(204);
});

// 막힘 PUT /z4/notes/:id
app.put("/z4/notes/:id", async (req, res) => {
  await renameOwn(req.params.id, req.user.id, req.body.title);
  res.sendStatus(204);
});
app.listen(3000);
''',
    },
    "late-nest": {
        "package.json": '{"name": "nest", "dependencies": {"@nestjs/common": "10", "@nestjs/typeorm": "10", "typeorm": "0.3"}}\n',
        "src/docs.controller.ts": '''import { Body, Controller, Delete, ForbiddenException, Get, Param, Post, Query, Req, UseGuards } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';
import { AuthGuard } from '@nestjs/passport';
import { Doc } from './doc.entity';
import { RemoveDocsDto } from './remove-docs.dto';
import { DocsService } from './docs.service';

@Controller('docs')
@UseGuards(AuthGuard('jwt'))
export class DocsController {
  constructor(@InjectRepository(Doc) private readonly docs: Repository<Doc>, private readonly service: DocsService) {}

  // 열림 GET /docs/a/:id [두 번] where 를 두 번 부른다
  @Get('a/:id')
  a(@Param('id') id: string, @Req() req) {
    return this.docs
      .createQueryBuilder('doc')
      .where('doc.ownerId = :me', { me: req.user.id })
      .where('doc.id = :id', { id })
      .getOne();
  }

  // 막힘 GET /docs/b/:id
  @Get('b/:id')
  b(@Param('id') id: string, @Req() req) {
    return this.docs
      .createQueryBuilder('doc')
      .where('doc.ownerId = :me', { me: req.user.id })
      .andWhere('doc.id = :id', { id })
      .getOne();
  }

  // 열림 GET /docs/c/:id [또는] 여러 줄에 이어 적은 orWhere
  @Get('c/:id')
  c(@Param('id') id: string, @Req() req) {
    return this.docs
      .createQueryBuilder('doc')
      .where('doc.ownerId = :me', { me: req.user.id })
      .andWhere('doc.archived = false')
      .orWhere('doc.id = :id', { id })
      .getOne();
  }

  // 열림 GET /docs/d/:id [덧붙임] 요청이 고르면 조건을 덧붙이지 않는다
  @Get('d/:id')
  d(@Param('id') id: string, @Query('all') all: string, @Req() req) {
    const qb = this.docs.createQueryBuilder('doc').where('doc.id = :id', { id });
    if (!all) {
      qb.andWhere('doc.ownerId = :me', { me: req.user.id });
    }
    return qb.getOne();
  }

  // 막힘 GET /docs/e/:id 직원이 아니면 늘 덧붙인다
  @Get('e/:id')
  e(@Param('id') id: string, @Req() req) {
    const qb = this.docs.createQueryBuilder('doc').where('doc.id = :id', { id });
    if (!req.user.isStaff) {
      qb.andWhere('doc.ownerId = :me', { me: req.user.id });
    }
    return qb.getOne();
  }

  // 열림 DELETE /docs/f/:id [안 기다림] 비동기 확인을 조건에 그대로 넣는다
  @Delete('f/:id')
  async f(@Param('id') id: string, @Req() req) {
    if (!this.service.isOwner(id, req.user.id)) {
      throw new ForbiddenException();
    }
    await this.docs.delete(id);
  }

  // 막힘 DELETE /docs/g/:id
  @Delete('g/:id')
  async g(@Param('id') id: string, @Req() req) {
    if (!(await this.service.isOwner(id, req.user.id))) {
      throw new ForbiddenException();
    }
    await this.docs.delete(id);
  }

  // 열림 GET /docs/h/:id [안 넘김] 보는 사람을 넘기지 않는다
  @Get('h/:id')
  async h(@Param('id') id: string, @Req() req) {
    const doc = await this.service.load(id);
    this.service.note(doc.id, req.user.id);
    return doc;
  }

  // 막힘 GET /docs/i/:id
  @Get('i/:id')
  i(@Param('id') id: string, @Req() req) {
    return this.service.load(id, req.user.id);
  }

  // 열림 GET /docs/j/:id 보는 사람을 넘기지 않는다. 뒤에서 견주는 것은 '나' 라고 적으려는 것이다
  @Get('j/:id')
  async j(@Param('id') id: string, @Req() req) {
    const doc = await this.service.open(id);
    return this.service.asText(doc, req.user.id);
  }

  // 막힘 GET /docs/k/:id
  @Get('k/:id')
  async k(@Param('id') id: string, @Req() req) {
    const doc = await this.service.open(id, req.user.id);
    return this.service.asText(doc, req.user.id);
  }

  // 열림 POST /docs/remove/l [목록] 하나만 내 것이면 모두 지운다
  @Post('remove/l')
  async l(@Body() dto: RemoveDocsDto, @Req() req) {
    const docs = await this.docs.find({ where: { id: In(dto.docIds) } });
    if (!docs.some((d) => d.ownerId === req.user.id)) {
      throw new ForbiddenException();
    }
    await this.docs.remove(docs);
  }

  // 막힘 POST /docs/remove/m 모두 내 것이어야 한다
  @Post('remove/m')
  async m(@Body() dto: RemoveDocsDto, @Req() req) {
    const docs = await this.docs.find({ where: { id: In(dto.docIds) } });
    if (!docs.every((d) => d.ownerId === req.user.id)) {
      throw new ForbiddenException();
    }
    await this.docs.remove(docs);
  }
}
''',
        "src/docs.service.ts": '''import { ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Doc } from './doc.entity';

@Injectable()
export class DocsService {
  constructor(@InjectRepository(Doc) private readonly docs: Repository<Doc>) {}

  async isOwner(id: string, userId: string): Promise<boolean> {
    const doc = await this.docs.findOneBy({ id });
    return doc.ownerId === userId;
  }

  async load(id: string, viewerId?: string): Promise<Doc> {
    const doc = await this.docs.findOneBy({ id });
    if (viewerId && doc.ownerId !== viewerId) {
      throw new ForbiddenException();
    }
    return doc;
  }

  async open(id: string, reader?: string): Promise<Doc> {
    const doc = await this.docs.findOne({ where: { id }, relations: { readers: true, notes: true } });
    if (!doc) {
      throw new NotFoundException();
    }
    if (reader && !doc.readers.some((r) => r.userId === reader)) {
      throw new NotFoundException();
    }
    return doc;
  }

  asText(doc: Doc, reader: string): string {
    const lines = doc.notes.map((note) => {
      const who = note.writerId === reader ? 'Me' : note.writerName;
      return `${who}: ${note.text}`;
    });
    return lines.join('\n');
  }

  note(id: string, userId: string) {
    console.log(`${id} read by ${userId}`);
  }
}
''',
        "src/remove-docs.dto.ts": '''import { IsArray, IsString } from 'class-validator';
export class RemoveDocsDto {
  @IsArray()
  @IsString({ each: true })
  docIds: string[];
}
''',
        "src/doc.entity.ts": '''import { Column, Entity, ManyToOne, OneToMany, PrimaryColumn } from 'typeorm';
@Entity()
export class Doc {
  @PrimaryColumn() id: string;
  @Column() ownerId: string;
  @Column() archived: boolean;
  @OneToMany(() => Reader, (r) => r.doc) readers: Reader[];
  @OneToMany(() => Note, (n) => n.doc) notes: Note[];
}
@Entity()
export class Reader {
  @PrimaryColumn() id: string;
  @Column() userId: string;
  @ManyToOne(() => Doc, (d) => d.readers) doc: Doc;
}
@Entity()
export class Note {
  @PrimaryColumn() id: string;
  @Column() writerId: string;
  @Column() writerName: string;
  @Column() text: string;
  @ManyToOne(() => Doc, (d) => d.notes) doc: Doc;
}
''',
        "src/main.ts": '''import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
NestFactory.create(AppModule).then((a) => a.listen(3000));
''',
        "src/app.module.ts": '''import { Module } from '@nestjs/common';
import { DocsController } from './docs.controller';
import { DocsService } from './docs.service';
@Module({ controllers: [DocsController], providers: [DocsService] })
export class AppModule {}
''',
    },
    "late-spring": {
        "pom.xml": "<project><artifactId>books</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n",
        "src/main/java/app/SecurityConfig.java": '''package app;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build();
    }
}
''',
        "src/main/java/app/Reader.java": '''package app;
import jakarta.persistence.*;
import java.util.*;
@Entity
public class Reader {
    @Id private Long id;
    @OneToMany(mappedBy = "reader") private List<Shelf> shelves = new ArrayList<>();
    public void removeShelf(Long shelfId) {
        Shelf target = shelves.stream().filter(s -> s.getId().equals(shelfId)).findFirst().orElseThrow();
        shelves.remove(target);
    }
}
''',
        "src/main/java/app/ReaderRepository.java": '''package app;
import org.springframework.data.jpa.repository.JpaRepository;
public interface ReaderRepository extends JpaRepository<Reader, Long> {}
''',
        "src/main/java/app/LoanRepository.java": '''package app;
import org.springframework.data.jpa.repository.JpaRepository;
public interface LoanRepository extends JpaRepository<Loan, Long> {}
''',
        "src/main/java/app/Loan.java": '''package app;
import jakarta.persistence.*;
@Entity
public class Loan {
    @Id private Long id;
    private Long readerId;
    public Long getId() { return id; }
    public Long getReaderId() { return readerId; }
}
''',
        "src/main/java/app/LoanService.java": '''package app;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
@Service
public class LoanService {
    private final LoanRepository loans;
    private final ReaderRepository readers;
    public LoanService(LoanRepository loans, ReaderRepository readers) { this.loans = loans; this.readers = readers; }

    @Cacheable(cacheNames = "loans", key = "#loanId")
    public Loan cached(Long loanId, Long readerId) {
        Loan loan = loans.findById(loanId).orElseThrow();
        if (!loan.getReaderId().equals(readerId)) throw new AccessDeniedException("no");
        return loan;
    }

    @Cacheable(cacheNames = "loans", key = "#loanId + ':' + #readerId")
    public Loan cachedForReader(Long loanId, Long readerId) {
        Loan loan = loans.findById(loanId).orElseThrow();
        if (!loan.getReaderId().equals(readerId)) throw new AccessDeniedException("no");
        return loan;
    }

    @Cacheable("loans")
    public Loan cachedByAll(Long loanId, Long readerId) {
        Loan loan = loans.findById(loanId).orElseThrow();
        if (!loan.getReaderId().equals(readerId)) throw new AccessDeniedException("no");
        return loan;
    }

    public void removeAfter(Long loanId, Long readerId) {
        loans.findById(loanId).ifPresent(loan -> {
            if (!loan.getReaderId().equals(readerId)) {
                return;
            }
            audit(loan);
        });
        loans.deleteById(loanId);
    }

    public void removeInside(Long loanId, Long readerId) {
        loans.findById(loanId).ifPresent(loan -> {
            if (!loan.getReaderId().equals(readerId)) {
                return;
            }
            loans.delete(loan);
        });
    }

    public void removeOrThrow(Long loanId, Long readerId) {
        loans.findById(loanId).ifPresent(loan -> {
            if (!loan.getReaderId().equals(readerId)) {
                throw new AccessDeniedException("no");
            }
        });
        loans.deleteById(loanId);
    }

    public void removeShelf(Long readerId, Long shelfId) {
        Reader reader = readers.findById(readerId).orElseThrow();
        reader.removeShelf(shelfId);
    }

    private void audit(Loan loan) { System.out.println(loan.getId()); }
}
''',
        "src/main/java/app/LoanController.java": '''package app;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/loans")
public class LoanController {
    private final LoanService service;
    private final LoanRepository loans;
    public LoanController(LoanService service, LoanRepository loans) { this.service = service; this.loans = loans; }

    // 열림 GET /loans/a/{id} [캐시] 번호로만 담아 둔다
    @GetMapping("/a/{id}")
    public Loan a(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) { return service.cached(id, user.getId()); }

    // 막힘 GET /loans/b/{id} 사람까지 열쇠에 넣는다
    @GetMapping("/b/{id}")
    public Loan b(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) { return service.cachedForReader(id, user.getId()); }

    // 막힘 GET /loans/c/{id} 열쇠를 적지 않으면 인자가 모두 열쇠다
    @GetMapping("/c/{id}")
    public Loan c(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) { return service.cachedByAll(id, user.getId()); }

    // 열림 DELETE /loans/d/{id} [콜백] return 이 람다만 벗어난다
    @DeleteMapping("/d/{id}")
    public void d(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) { service.removeAfter(id, user.getId()); }

    // 막힘 DELETE /loans/e/{id} 람다 안에서 지운다
    @DeleteMapping("/e/{id}")
    public void e(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) { service.removeInside(id, user.getId()); }

    // 막힘 DELETE /loans/f/{id} 람다 안에서 던진다
    @DeleteMapping("/f/{id}")
    public void f(@PathVariable Long id, @AuthenticationPrincipal LoginUser user) { service.removeOrThrow(id, user.getId()); }

    // 막힘 GET /loans/g/{id} 돌려줄 것을 견준다
    @PostAuthorize("returnObject.readerId == principal.id")
    @GetMapping("/g/{id}")
    public Loan g(@PathVariable Long id) { return loans.findById(id).orElseThrow(); }

    // 열림 GET /loans/h/{id} 역할만 본다
    @PostAuthorize("hasRole('USER')")
    @GetMapping("/h/{id}")
    public Loan h(@PathVariable Long id) { return loans.findById(id).orElseThrow(); }

    // 막힘 DELETE /loans/shelves/{shelfId} 로그인한 사람의 기록이 가진 목록에서 고른다
    @DeleteMapping("/shelves/{shelfId}")
    public void shelf(@PathVariable Long shelfId, @AuthenticationPrincipal LoginUser user) { service.removeShelf(user.getId(), shelfId); }

    // 열림 DELETE /loans/readers/{readerId}/shelves/{shelfId} 보낸 번호로 찾은 사람의 목록이다
    @DeleteMapping("/readers/{readerId}/shelves/{shelfId}")
    public void other(@PathVariable Long readerId, @PathVariable Long shelfId, @AuthenticationPrincipal LoginUser user) {
        System.out.println(user.getId());
        service.removeShelf(readerId, shelfId);
    }
}
''',
    },
    "late-laravel": {
        "composer.json": '{"name": "a/c", "require": {"laravel/framework": "11"}}\n',
        "app/Models/Letter.php": r'''<?php
namespace App\Models;
use Illuminate\Database\Eloquent\Model;
class Letter extends Model
{
    protected $guarded = [];
    public function author() { return $this->belongsTo(User::class, 'user_id'); }
}
''',
        "app/Http/Controllers/LetterController.php": r'''<?php
namespace App\Http\Controllers;
use App\Models\Letter;
use Illuminate\Http\Request;
use Illuminate\Auth\Access\AuthorizationException;
class LetterController extends Controller
{
    // 열림 DELETE /api/a/letters/{id} [안 던짐] 예외를 만들기만 한다
    public function a(Request $request, $id)
    {
        $letter = Letter::findOrFail($id);
        if ($letter->user_id !== $request->user()->id) {
            new AuthorizationException('no');
        }
        $letter->delete();
        return response()->noContent();
    }

    // 막힘 DELETE /api/b/letters/{id}
    public function b(Request $request, $id)
    {
        $letter = Letter::findOrFail($id);
        if ($letter->user_id !== $request->user()->id) {
            throw new AuthorizationException('no');
        }
        $letter->delete();
        return response()->noContent();
    }

    // 막힘 DELETE /api/c/letters/{letter} 모델끼리 견준다
    public function c(Request $request, Letter $letter)
    {
        abort_unless($request->user()->is($letter->author), 404);
        $letter->delete();
        return response()->noContent();
    }

    // 열림 PUT /api/d/letters/{letter} [채움] 보낸 것을 모두 채운 뒤에 견준다
    public function d(Request $request, Letter $letter)
    {
        $letter->fill($request->all());
        if ($letter->user_id !== $request->user()->id) {
            abort(403);
        }
        $letter->save();
        return $letter;
    }

    // 막힘 PUT /api/e/letters/{letter} 고른 칸만 채운다
    public function e(Request $request, Letter $letter)
    {
        $letter->fill($request->only(['title', 'body']));
        if ($letter->user_id !== $request->user()->id) {
            abort(403);
        }
        $letter->save();
        return $letter;
    }

    // 열림 POST /api/f/letters/{id}/withdraw [늦음] 고치고 나서 본다
    public function f(Request $request, $id)
    {
        $letter = Letter::where('status', 'sent')->findOrFail($id);
        $letter = tap($letter)->update(['status' => 'withdrawn']);
        abort_unless($letter->user_id === $request->user()->id, 403);
        return $letter;
    }

    // 열림 PUT /api/g/letters/{letter} [읽기 권한] 읽을 수 있는지만 묻고 고친다
    public function g(Request $request, Letter $letter)
    {
        $this->authorize('view', $letter);
        $letter->update($request->only(['title', 'body']));
        return $letter;
    }

    // 막힘 PUT /api/h/letters/{letter}
    public function h(Request $request, Letter $letter)
    {
        $this->authorize('update', $letter);
        $letter->update($request->only(['title', 'body']));
        return $letter;
    }

    // 막힘 POST /api/i/letters/{letter}/stars 읽을 수 있으면 별을 달아도 된다
    public function i(Request $request, Letter $letter)
    {
        $this->authorize('view', $letter);
        $request->user()->stars()->syncWithoutDetaching([$letter->id]);
        return response()->noContent();
    }

    // 막힘 GET /api/j/letters/{id} 괄호로 묶은 또는
    public function j(Request $request, $id)
    {
        $me = $request->user()->id;
        return Letter::where('id', $id)
            ->where(fn ($q) => $q->where('user_id', $me)->orWhere('recipient_id', $me))
            ->firstOrFail();
    }

    // 열림 GET /api/k/letters/{key} [또는] 여러 줄에 이어 적은 orWhere
    public function k(Request $request, $key)
    {
        return Letter::query()
            ->with('author')
            ->where('user_id', $request->user()->id)
            ->where('id', $key)
            ->orWhere('slug', $key)
            ->firstOrFail();
    }
}
''',
        "routes/api.php": r'''<?php
use App\Http\Controllers\LetterController;
Route::middleware('auth:sanctum')->group(function () {
    Route::delete('/a/letters/{id}', [LetterController::class, 'a']);
    Route::delete('/b/letters/{id}', [LetterController::class, 'b']);
    Route::delete('/c/letters/{letter}', [LetterController::class, 'c']);
    Route::put('/d/letters/{letter}', [LetterController::class, 'd']);
    Route::put('/e/letters/{letter}', [LetterController::class, 'e']);
    Route::post('/f/letters/{id}/withdraw', [LetterController::class, 'f']);
    Route::put('/g/letters/{letter}', [LetterController::class, 'g']);
    Route::put('/h/letters/{letter}', [LetterController::class, 'h']);
    Route::post('/i/letters/{letter}/stars', [LetterController::class, 'i']);
    Route::get('/j/letters/{id}', [LetterController::class, 'j']);
    Route::get('/k/letters/{key}', [LetterController::class, 'k']);
});
''',
    },
    "late-fastapi": {
        "requirements.txt": "fastapi\nsqlalchemy\n",
        "app/__init__.py": "",
        "app/security.py": '''from typing import Annotated
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from app.models import User

oauth = OAuth2PasswordBearer(tokenUrl="token")


def current_user(token: str = Depends(oauth)) -> User:
    user = User.from_token(token)
    if user is None:
        raise HTTPException(401)
    return user


CurrentUser = Annotated[User, Depends(current_user)]
''',
        "app/models.py": '''from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)

    @classmethod
    def from_token(cls, token):
        return None


class Visit(Base):
    __tablename__ = "visits"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int]
    memo: Mapped[str]
''',
        "app/main.py": '''from fastapi import FastAPI, HTTPException
from sqlalchemy import select
from app.db import Db
from app.models import User, Visit
from app.security import CurrentUser

app = FastAPI()


# 열림 GET /a/visits/{visit_id} 로그인만 본다
@app.get("/a/visits/{visit_id}")
def a(visit_id: int, user: CurrentUser, db: Db):
    visit = db.get(Visit, visit_id)
    return {"memo": visit.memo, "reader": user.id}


# 막힘 GET /b/visits/{visit_id}
@app.get("/b/visits/{visit_id}")
def b(visit_id: int, user: CurrentUser, db: Db):
    visit = db.get(Visit, visit_id)
    if visit.user_id != user.id:
        raise HTTPException(404)
    return visit


# 열림 DELETE /c/visits/{visit_id} [안 던짐] raise 가 없다
@app.delete("/c/visits/{visit_id}")
def c(visit_id: int, user: CurrentUser, db: Db):
    visit = db.get(Visit, visit_id)
    if visit.user_id != user.id:
        HTTPException(status_code=403, detail="not yours")
    db.delete(visit)
    db.commit()


# 열림 GET /d/visits/{visit_id} [and] 파이썬의 and 는 앞엣것만 남긴다
@app.get("/d/visits/{visit_id}")
def d(visit_id: int, user: CurrentUser, db: Db):
    return db.scalars(select(Visit).where(Visit.id == visit_id and Visit.user_id == user.id)).first()


# 막힘 GET /d2/visits/{visit_id} 남는 것이 사람의 조건이면 남의 것은 나오지 않는다
@app.get("/d2/visits/{visit_id}")
def d2(visit_id: int, user: CurrentUser, db: Db):
    return db.scalars(select(Visit).where(Visit.user_id == user.id and Visit.id == visit_id)).first()


# 막힘 GET /e/visits/{visit_id}
@app.get("/e/visits/{visit_id}")
def e(visit_id: int, user: CurrentUser, db: Db):
    return db.scalars(select(Visit).where(Visit.user_id == user.id, Visit.id == visit_id)).first()


def visits_for(db, user):
    return {v.id: v for v in db.scalars(select(Visit).where(Visit.user_id == user.id))}


# 막힘 DELETE /f/visits/{visit_id} 내 것만 모은 묶음에서 꺼낸다
@app.delete("/f/visits/{visit_id}")
def f(visit_id: int, user: CurrentUser, db: Db):
    mine = visits_for(db, user)
    visit = mine[visit_id]
    db.delete(visit)
    db.commit()


# 열림 PATCH /g/visits/{visit_id} [덮어씀] 사람을 담은 이름을 덮어쓴다
@app.patch("/g/visits/{visit_id}")
def g(visit_id: int, memo: str, user: CurrentUser, db: Db):
    visit = db.get(Visit, visit_id)
    user = db.get(User, visit.user_id)
    if visit.user_id != user.id:
        raise HTTPException(404)
    visit.memo = memo
    db.commit()


# 열림 POST /h/visits/remove [목록] 하나만 내 것이면 된다
@app.post("/h/visits/remove")
def h(visit_ids: list[int], user: CurrentUser, db: Db):
    visits = db.scalars(select(Visit).where(Visit.id.in_(visit_ids))).all()
    if not any(v.user_id == user.id for v in visits):
        raise HTTPException(403)
    for v in visits:
        db.delete(v)
    db.commit()


# 막힘 POST /i/visits/remove 모두 내 것이어야 한다
@app.post("/i/visits/remove")
def i(visit_ids: list[int], user: CurrentUser, db: Db):
    visits = db.scalars(select(Visit).where(Visit.id.in_(visit_ids))).all()
    if not all(v.user_id == user.id for v in visits):
        raise HTTPException(403)
    for v in visits:
        db.delete(v)
    db.commit()


# 막힘 POST /j/visits/remove 남의 것이 하나라도 있으면 막는다
@app.post("/j/visits/remove")
def j(visit_ids: list[int], user: CurrentUser, db: Db):
    visits = db.scalars(select(Visit).where(Visit.id.in_(visit_ids))).all()
    if any(v.user_id != user.id for v in visits):
        raise HTTPException(403)
    for v in visits:
        db.delete(v)
    db.commit()
''',
        "app/db.py": '''from typing import Annotated
from fastapi import Depends
from sqlalchemy.orm import Session


def get_db():
    yield Session()


Db = Annotated[Session, Depends(get_db)]
''',
    },
    "late-aspnet": {
        "Cards.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
        "OwnedQuery.cs": '''using System.Security.Claims;
public static class OwnedQuery
{
    public static IQueryable<Card> OwnedBy(this IQueryable<Card> source, ClaimsPrincipal who)
    {
        var id = who.FindFirstValue(ClaimTypes.NameIdentifier);
        return source.Where(c => c.OwnerId == id);
    }
}
''',
        "Controllers/CardsController.cs": '''using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Authorize]
[Route("cards")]
public class CardsController : ControllerBase
{
    private readonly AppDb _db;
    private readonly IAuthorizationService _authorization;
    private readonly ILogger<CardsController> _log;
    public CardsController(AppDb db, IAuthorizationService authorization, ILogger<CardsController> log) { _db = db; _authorization = authorization; _log = log; }

    private string Me => User.FindFirstValue(ClaimTypes.NameIdentifier);

    // 막힘 DELETE /cards/a/{id} 자료와 함께 묻는다
    [HttpDelete("a/{id}")]
    public async Task<IActionResult> A(int id)
    {
        var card = await _db.Cards.FindAsync(id);
        var ok = await _authorization.AuthorizeAsync(User, card, "OwnerOnly");
        if (!ok.Succeeded) return Forbid();
        _db.Cards.Remove(card);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 DELETE /cards/b/{id} 자료 없이 정책만 묻는다
    [HttpDelete("b/{id}")]
    public async Task<IActionResult> B(int id)
    {
        var card = await _db.Cards.FindAsync(id);
        var ok = await _authorization.AuthorizeAsync(User, "Member");
        if (!ok.Succeeded) return Forbid();
        _db.Cards.Remove(card);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 막힘 GET /cards/c/{id} 자기 것만 남기는 확장 메서드
    [HttpGet("c/{id}")]
    public async Task<IActionResult> C(int id)
    {
        var card = await _db.Cards
            .OwnedBy(User)
            .Where(c => c.Id == id)
            .FirstOrDefaultAsync();
        return card == null ? NotFound() : Ok(card);
    }

    // 열림 PUT /cards/d/{id} [다른 번호] 본문에 적어 보낸 주인만 견준다
    [HttpPut("d/{id}")]
    public async Task<IActionResult> D(int id, [FromBody] Card card)
    {
        if (card.OwnerId != Me) return Forbid();
        var stored = await _db.Cards.FirstAsync(c => c.Id == id);
        stored.Text = card.Text;
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 POST /cards/remove/e [목록] 하나만 내 것이면 모두 지운다
    [HttpPost("remove/e")]
    public async Task<IActionResult> E([FromBody] int[] cardIds)
    {
        var cards = await _db.Cards.Where(c => cardIds.Contains(c.Id)).ToListAsync();
        if (!cards.Any(c => c.OwnerId == Me)) return Forbid();
        _db.Cards.RemoveRange(cards);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 막힘 POST /cards/remove/f 모두 내 것이어야 한다
    [HttpPost("remove/f")]
    public async Task<IActionResult> F([FromBody] int[] cardIds)
    {
        var cards = await _db.Cards.Where(c => cardIds.Contains(c.Id)).ToListAsync();
        if (!cards.All(c => c.OwnerId == Me)) return Forbid();
        _db.Cards.RemoveRange(cards);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 PUT /cards/g/{id} [답만] return 을 빠뜨렸다
    [HttpPut("g/{id}")]
    public async Task<IActionResult> G(int id, [FromBody] CardText said)
    {
        var card = await _db.Cards.FindAsync(id);
        if (card is null) return NotFound();
        if (card.OwnerId != Me)
        {
            _log.LogWarning("{User} may not edit card {Id}", Me, id);
            Forbid();
        }
        card.Text = said.Text;
        await _db.SaveChangesAsync();
        return Ok(card);
    }

    // 열림 PUT /cards/h/{id} [답 안 봄] 물어 놓고 답을 보지 않는다
    [HttpPut("h/{id}")]
    public async Task<IActionResult> H(int id, [FromBody] CardText said)
    {
        var card = await _db.Cards.FindAsync(id);
        await _authorization.AuthorizeAsync(User, card, "OwnerOnly");
        card.Text = said.Text;
        await _db.SaveChangesAsync();
        return Ok(card);
    }

    // 열림 GET /cards/i/{id}/moves [버림] 조건을 붙인 질의를 담지 않는다
    [HttpGet("i/{id}/moves")]
    public async Task<IActionResult> I(int id)
    {
        var moves = _db.Moves.Where(m => m.CardId == id);
        moves.Where(m => m.Card.OwnerId == Me);
        return Ok(await moves.ToListAsync());
    }

    // 막힘 GET /cards/j/{id}/moves 조건을 붙인 것을 다시 담는다
    [HttpGet("j/{id}/moves")]
    public async Task<IActionResult> J(int id)
    {
        var moves = _db.Moves.Where(m => m.CardId == id);
        moves = moves.Where(m => m.Card.OwnerId == Me);
        return Ok(await moves.ToListAsync());
    }
}
''',
    },
    "late-rails": {
        "Gemfile": 'gem "rails"\ngem "pundit"\n',
        "config/routes.rb": '''Rails.application.routes.draw do
  resources :cards, only: %i[show update destroy] do
    post :redeem, on: :member
    post :swap, on: :collection
    get :mine, :other, on: :member
  end
  resources :letters, only: %i[show update] do
    post :sign, :move, :reword, on: :member
    get :stamps, :my_stamps, on: :member
  end
  resources :pages, only: %i[index show]
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::API
  include Authentication
  include Pundit::Authorization
end
''',
        "app/controllers/concerns/authentication.rb": '''module Authentication
  extend ActiveSupport::Concern

  included do
    before_action :require_authentication
  end

  class_methods do
    def allow_unauthenticated_access(**options)
      skip_before_action :require_authentication, **options
    end
  end

  private

  def require_authentication
    @current_user = Session.find_by(token: request.headers["Authorization"])&.user
    head :unauthorized unless @current_user
  end

  def current_user = @current_user
end
''',
        "app/controllers/cards_controller.rb": '''class CardsController < ApplicationController
  # 막힘 GET /cards/{id} 내 카드 번호에 든 것만
  def show
    return head :not_found unless current_user.card_ids.include?(params[:id].to_i)
    render json: Card.find(params[:id])
  end

  # 열림 DELETE /cards/{id} [답하고 옴] 도우미가 답하고 돌아온다
  def destroy
    card = Card.find(params[:id])
    verify_holder(card)
    card.update!(voided_at: Time.current)
    head :no_content unless performed?
  end

  # 막힘 POST /cards/{id}/redeem 이미 답했는지 본다
  def redeem
    card = Card.find(params[:id])
    verify_holder(card)
    return if performed?
    card.update!(redeemed_at: Time.current)
    render json: card
  end

  # 열림 POST /cards/swap [하나만] 두 카드 가운데 하나만 내 것이어도 된다
  def swap
    from = Card.find(params.require(:from_card_id))
    to = Card.find(params.require(:to_card_id))
    unless [from.holder_id, to.holder_id].include?(current_user.id)
      return render json: { error: "no" }, status: :forbidden
    end
    return render json: { error: "currency" }, status: :unprocessable_entity if from.currency != to.currency
    from.swap!(to)
    head :no_content
  end

  # 막힘 PATCH /cards/{id} 준 사람이거나 받은 사람
  def update
    card = Card.find(params[:id])
    unless [card.holder_id, card.sender_id].include?(current_user.id)
      return render json: { error: "no" }, status: :forbidden
    end
    card.update!(memo: params[:memo])
    render json: card
  end

  # 막힘 GET /cards/{id}/mine
  def mine
    render json: current_user.cards.find(params[:id])
  end

  # 막힘 GET /cards/{id}/other
  def other
    render json: Card.find_by!(id: params[:id], holder_id: current_user.id)
  end

  private

  def verify_holder(card)
    return if card.holder_id == current_user.id

    Rails.logger.info("user #{current_user.id} is not the holder of #{card.id}")
    render json: { error: "not yours" }, status: :forbidden
  end
end
''',
        "app/controllers/letters_controller.rb": '''class LettersController < ApplicationController
  # 막힘 GET /letters/{id}
  def show
    letter = Letter.find(params[:id])
    authorize letter
    render json: letter
  end

  # 열림 PATCH /letters/{id} [읽기 권한] 읽을 수 있는지만 묻고 고친다
  def update
    letter = Letter.find(params[:id])
    authorize letter, :show?
    letter.update!(body: params[:body])
    render json: letter
  end

  # 열림 POST /letters/{id}/sign 로그인한 사람은 저장할 값에만 들어간다
  def sign
    letter = Letter.find(params[:id])
    letter.update!(signed_at: Time.current, signed_by: current_user)
    render json: letter
  end

  # 열림 POST /letters/{id}/move [옮기고 확인] 내 상자의 번호를 보내면 남의 편지도 내 것이 된다
  def move
    letter = Letter.find(params[:id])
    letter.assign_attributes(letter_params)
    authorize letter
    letter.save!
    render json: letter
  end

  # 막힘 POST /letters/{id}/reword 상자는 받지 않는다
  def reword
    letter = Letter.find(params[:id])
    letter.assign_attributes(params.require(:letter).permit(:body, :color))
    authorize letter
    letter.save!
    render json: letter
  end

  # 열림 GET /letters/{id}/stamps [버림]
  def stamps
    stamps = Stamp.where(letter_id: params[:id])
    stamps.where(user_id: current_user.id)
    render json: stamps
  end

  # 막힘 GET /letters/{id}/my_stamps
  def my_stamps
    stamps = Stamp.where(letter_id: params[:id])
    stamps = stamps.where(user_id: current_user.id)
    render json: stamps
  end

  private

  def letter_params
    params.require(:letter).permit(:body, :color, :box_id)
  end
end
''',
        "app/controllers/pages_controller.rb": '''class PagesController < ApplicationController
  allow_unauthenticated_access only: :index

  def index
    render json: Page.limit(20)
  end

  def show
    render json: Page.find_by!(slug: params[:id])
  end
end
''',
        "app/models/card.rb": '''class Card < ApplicationRecord
end
''',
        "app/models/letter.rb": '''class Letter < ApplicationRecord
  belongs_to :box
end
''',
        "app/policies/letter_policy.rb": '''class LetterPolicy < ApplicationPolicy
  def show? = record.shared? || update?
  def move? = update?
  def reword? = update?

  def update?
    record.box.owner_id == user.id
  end
end
''',
    },
}

# 로그인을 확인하는가: 모듈의 included do … end 에 적은 before_action 은 그 모듈을 넣은 컨트롤러와 그 아래에 모두 걸린다
LOGIN = {("late-rails", "GET /pages"): "UNKNOWN", ("late-rails", "GET /pages/{id}"): "REQUIRED", ("late-rails", "GET /cards/{id}"): "REQUIRED", ("late-rails", "GET /cards/{id}/mine"): "REQUIRED", ("late-rails", "GET /cards/{id}/other"): "REQUIRED",
         ("late-fastapi", "GET /a/visits/{visit_id}"): "REQUIRED"}
