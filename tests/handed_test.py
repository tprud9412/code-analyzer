"""앞의 코드가 넘겨준 로그인한 사람의 값으로 확인하는가 (analyzer/code/handed.py · samedata.py · rpcs.py). 표본은 이 시험을 위해 지어낸 것이다.

  파라미터 표시  get(@CurrentOrg() org)            createParamDecorator 의 본문이 로그인 쪽을 돌려줄 때만. @UserLocale() 은 사람이 아니고 @Bearer() 는 확인 전의 값이다
  감싼 함수      withTeam(async (req, { params, team }) => …)
  앞에 선 가드    @UseGuards(TeamGuard) · 앱 전체 가드 + @Permissions(…)       요청의 teamId 를 로그인한 사람과 함께 확인한다. 표시가 없으면 그냥 통과시키는 가드는 확인한 것이 아니다
  넘겨서 견주기   if (order.teamId !== ctx.session.teamId) throw …             제 것을 막는 === 는 확인이 아니다
  번호마다       부모 폴더만 확인하고 고칠 폴더는 확인하지 않은 것
  같은 자료      파일이 달라도 같은 표를 고르는 다른 기능이 본보기가 된다
  주소          tRPC 라우터 이름을 이어 붙인 것, 권한 도우미로 만든 절차, 서버 액션, { handler } 로 감싼 Next.js 처리기
  풀어 받기      ({ input: { botId, logId }, ctx: { user } }) => … 의 번호와 로그인한 사람
  그 자리의 확인  t.procedure.use(async ({ ctx, next }) => { … }) 가 막는지는 이름이 아니라 본문을 보고 안다
  별칭          tsconfig 의 "@/*" 와 "**/*.ts" 를 주석(/* … */)으로 잘못 읽지 않는다

  python tests/handed_test.py
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")

SRC = {
    "nest": {"package.json": '{"name":"nest","dependencies":{"@nestjs/common":"10","@nestjs/core":"10","@prisma/client":"6"}}\n', "src/main.ts": """import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }
bootstrap();
""", "src/app.module.ts": """import { MiddlewareConsumer, Module, NestModule } from '@nestjs/common';
import { AuthMiddleware } from './auth/auth.middleware';
import { DocsController } from './docs.controller';
import { TeamsController } from './teams.controller';
import { BoardsController } from './boards.controller';
import { ReportsController } from './reports.controller';
import { InvitesController } from './invites.controller';

@Module({ controllers: [DocsController, TeamsController, BoardsController, ReportsController, InvitesController] })
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer) { consumer.apply(AuthMiddleware).forRoutes('*'); }
}
""", "src/auth/auth.middleware.ts": """import { HttpException, Injectable, NestMiddleware } from '@nestjs/common';
import { verify } from 'jsonwebtoken';
@Injectable()
export class AuthMiddleware implements NestMiddleware {
  use(req: any, _res: any, next: any) {
    if (!req.headers.auth) throw new HttpException('Unauthorized', 401);
    req.user = verify(req.headers.auth, process.env.JWT_SECRET!);
    req.org = { id: req.user.organizationId };
    next();
  }
}
""", "src/invites.controller.ts": """import { CanActivate, Controller, ExecutionContext, ForbiddenException, Get, Injectable, Param, Post, UseGuards } from '@nestjs/common';
import { PrismaService } from './prisma.service';

@Injectable()
export class InviteeGuard implements CanActivate {
  constructor(private prisma: PrismaService) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    const invite = await this.prisma.invite.findUnique({ where: { id: request.params.inviteId } });
    if (invite.email.toLowerCase() !== request.user.email.toLowerCase()) throw new ForbiddenException();
    return true;
  }
}

@Injectable()
export class ShortGuard implements CanActivate {
  constructor(private prisma: PrismaService) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    if ((await this.prisma.invite.findUnique({ where: { id: request.params.inviteId } })).userId !== request.user.id) throw new ForbiddenException();
    return true;
  }
}

@Controller('invites')
export class InvitesController {
  constructor(private prisma: PrismaService) {}

  @Post('ok/:inviteId/accept')
  @UseGuards(InviteeGuard)
  async accept(@Param('inviteId') inviteId: string) {
    return this.prisma.invite.update({ where: { id: inviteId }, data: { accepted: true } });
  }

  @Post('ok/:inviteId/close')
  @UseGuards(ShortGuard)
  async close(@Param('inviteId') inviteId: string) {
    return this.prisma.invite.update({ where: { id: inviteId }, data: { closed: true } });
  }

  @Get('bad/:inviteId')
  read(@Param('inviteId') inviteId: string) {
    return this.prisma.invite.findUnique({ where: { id: inviteId } });
  }
}
""", "src/auth/marks.ts": """import { createParamDecorator, ExecutionContext, SetMetadata } from '@nestjs/common';
export const CurrentOrg = createParamDecorator((_d: unknown, ctx: ExecutionContext) => ctx.switchToHttp().getRequest().org);
export const Me = createParamDecorator((_d: unknown, ctx: ExecutionContext) => {
  const request = ctx.switchToHttp().getRequest();
  return request.user;
});
export const UserLocale = createParamDecorator((_d: unknown, ctx: ExecutionContext) => ctx.switchToHttp().getRequest().headers['accept-language']);
export const Bearer = createParamDecorator((_d: unknown, ctx: ExecutionContext) => ctx.switchToHttp().getRequest().headers.authorization);
export const RoleNeeded = (role: string) => SetMetadata('role-needed', role);
""", "src/auth/team.guard.ts": """import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { PrismaService } from '../prisma.service';

@Injectable()
export class TeamGuard implements CanActivate {
  constructor(private prisma: PrismaService) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    const { teamId } = request.params;
    const member = await this.prisma.member.findFirst({ where: { teamId, userId: request.user.id } });
    if (!member) throw new ForbiddenException();
    return true;
  }
}

@Injectable()
export class RoleGuard implements CanActivate {
  constructor(private reflector: Reflector, private prisma: PrismaService) {}
  async canActivate(context: ExecutionContext) {
    const need = this.reflector.get('role-needed', context.getHandler());
    if (!need) return true;
    const request = context.switchToHttp().getRequest();
    const member = await this.prisma.member.findFirst({ where: { teamId: request.params.teamId, userId: request.user.id, role: need } });
    if (!member) throw new ForbiddenException();
    return true;
  }
}
""", "src/prisma.service.ts": """import { Injectable } from '@nestjs/common';
import { PrismaClient } from '@prisma/client';
@Injectable()
export class PrismaService extends PrismaClient {}
""", "src/docs.controller.ts": """import { Body, Controller, Delete, Get, Param, Patch } from '@nestjs/common';
import { Bearer, CurrentOrg, Me, UserLocale } from './auth/marks';
import { PrismaService } from './prisma.service';

@Controller('/docs')
export class DocsController {
  constructor(private prisma: PrismaService) {}

  @Get('/ok/org/:id')
  okOrg(@CurrentOrg() org: any, @Param('id') id: string) { return this.prisma.doc.findFirst({ where: { id, organizationId: org.id } }); }

  @Patch('/ok/me/:id')
  async okMe(@Me() who: any, @Param('id') id: string, @Body('title') title: string) {
    const doc = await this.prisma.doc.findUnique({ where: { id } });
    if (!doc || doc.ownerId !== who.id) throw new Error('없는 문서');
    return this.prisma.doc.update({ where: { id }, data: { title } });
  }

  @Get('/bad/locale/:id')
  badLocale(@UserLocale() lang: string, @Param('id') id: string) { return this.prisma.doc.findFirst({ where: { id, lang } }); }

  @Get('/bad/bearer/:id')
  badBearer(@Bearer() token: string, @Param('id') id: string) { console.log(token); return this.prisma.doc.findUnique({ where: { id } }); }

  // 제 것이면 막는다: 남의 것을 막는 확인이 아니다
  @Delete('/bad/mine/:id')
  async badMine(@Me() who: any, @Param('id') id: string) {
    const doc = await this.prisma.doc.findUnique({ where: { id } });
    if (doc.ownerId === who.id) throw new Error('자기 문서는 여기서 지울 수 없다');
    return this.prisma.doc.delete({ where: { id } });
  }
}
""", "src/teams.controller.ts": """import { Controller, Delete, Get, Param, UseGuards } from '@nestjs/common';
import { RoleNeeded } from './auth/marks';
import { RoleGuard, TeamGuard } from './auth/team.guard';
import { PrismaService } from './prisma.service';

@Controller('/teams')
export class TeamsController {
  constructor(private prisma: PrismaService) {}

  @UseGuards(TeamGuard)
  @Get('/ok/guard/:teamId')
  okGuard(@Param('teamId') teamId: string) { return this.prisma.team.findUnique({ where: { id: teamId } }); }

  @UseGuards(RoleGuard)
  @RoleNeeded('owner')
  @Delete('/ok/role/:teamId')
  okRole(@Param('teamId') teamId: string) { return this.prisma.team.delete({ where: { id: teamId } }); }

  // 가드는 붙어 있지만 표시가 없어 그냥 통과시킨다
  @UseGuards(RoleGuard)
  @Delete('/bad/unmarked/:teamId')
  badUnmarked(@Param('teamId') teamId: string) { return this.prisma.team.delete({ where: { id: teamId } }); }
}
""", "src/boards.controller.ts": """import { Body, Controller, Param, Patch } from '@nestjs/common';
import { Me } from './auth/marks';
import { PrismaService } from './prisma.service';

@Controller('/boards')
export class BoardsController {
  constructor(private prisma: PrismaService) {}

  // 옮겨 넣을 판만 확인하고 고치는 판은 확인하지 않는다
  @Patch('/bad/other/:boardId')
  async badOther(@Me() me: any, @Param('boardId') boardId: string, @Body('parentId') parentId: string) {
    const parent = await this.prisma.board.findUnique({ where: { id: parentId } });
    if (parent.ownerId !== me.id) throw new Error('없는 판');
    return this.prisma.board.update({ where: { id: boardId }, data: { parentId } });
  }

  @Patch('/ok/both/:boardId')
  async okBoth(@Me() me: any, @Param('boardId') boardId: string, @Body('parentId') parentId: string) {
    const parent = await this.prisma.board.findUnique({ where: { id: parentId } });
    if (parent.ownerId !== me.id) throw new Error('없는 판');
    return this.prisma.board.updateMany({ where: { id: boardId, ownerId: me.id }, data: { parentId } });
  }
}
""", "src/reports.controller.ts": """import { Controller, Get, Param } from '@nestjs/common';
import { PrismaService } from './prisma.service';

@Controller('/reports')
export class ReportsController {
  constructor(private prisma: PrismaService) {}

  @Get('/bad/docs/:id')
  report(@Param('id') id: string) { return this.prisma.doc.findUnique({ where: { id } }); }
}
"""},
    "next": {"package.json": '{"name":"next-app","dependencies":{"next":"15","next-auth":"4","next-safe-action":"7","@prisma/client":"6"}}\n', "lib/prisma.ts": """import { PrismaClient } from "@prisma/client";
export default new PrismaClient();
""", "lib/with-team.ts": """import { getServerSession } from "next-auth/next";
import { NextResponse } from "next/server";
import prisma from "./prisma";

export const withTeam = (handler: any) => async (req: any, { params }: { params: Promise<any> }) => {
  const session = await getServerSession();
  if (!session?.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const p = await params;
  const member = await prisma.member.findUnique({ where: { userId_teamId: { userId: session.user.id, teamId: p.teamId } } });
  if (!member) return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  return handler(req, { params: p, team: { id: member.teamId }, session });
};
""", "lib/with-api.ts": """import { getServerSession } from "next-auth/next";
export const withApi = ({ handler }: any) => async (req: any, props: any) => {
  const session = await getServerSession();
  if (!session?.user) return new Response(null, { status: 401 });
  return handler({ req, props, user: session.user });
};
""", "lib/safe-action.ts": """import { createSafeActionClient } from "next-safe-action";
import { getServerSession } from "next-auth";
export const actionClient = createSafeActionClient();
export const authClient = actionClient.use(async ({ next }) => {
  const session = await getServerSession();
  if (!session?.user) throw new Error("로그인하세요");
  return next({ ctx: { user: session.user } });
});
""", "app/api/teams/[teamId]/ok/rooms/[id]/route.ts": """import { withTeam } from "@/lib/with-team";
import prisma from "@/lib/prisma";
export const GET = withTeam(async (_req: any, { params, team }: any) => {
  return Response.json(await prisma.room.findFirst({ where: { id: params.id, teamId: team.id } }));
});
""", "app/api/teams/[teamId]/bad/rooms/[id]/route.ts": """import { withTeam } from "@/lib/with-team";
import prisma from "@/lib/prisma";
export const GET = withTeam(async (_req: any, { params }: any) => {
  return Response.json(await prisma.room.findUnique({ where: { id: params.id } }));
});
""", "app/api/ok/files/[fileId]/route.ts": """import { withApi } from "@/lib/with-api";
import prisma from "@/lib/prisma";
export const DELETE = withApi({
  handler: async ({ props, user }: any) => {
    const params = await props.params;
    await prisma.file.deleteMany({ where: { id: params.fileId, ownerId: user.id } });
    return Response.json({ ok: true });
  },
});
""", "app/api/bad/files/[fileId]/route.ts": """import { withApi } from "@/lib/with-api";
import prisma from "@/lib/prisma";
export const DELETE = withApi({
  handler: async ({ props }: any) => {
    const params = await props.params;
    await prisma.file.delete({ where: { id: params.fileId } });
    return Response.json({ ok: true });
  },
});
""", "app/actions.ts": """"use server";
import { z } from "zod";
import { authClient } from "@/lib/safe-action";
import prisma from "@/lib/prisma";
const Z = z.object({ memoId: z.string(), text: z.string() });
export const okSaveMemo = authClient.schema(Z).action(async ({ parsedInput, ctx }) => {
  return prisma.memo.updateMany({ where: { id: parsedInput.memoId, userId: ctx.user.id }, data: { text: parsedInput.text } });
});
export const badSaveMemo = authClient.schema(Z).action(async ({ parsedInput }) => {
  return prisma.memo.update({ where: { id: parsedInput.memoId }, data: { text: parsedInput.text } });
});
"""},
    "trpc": {"package.json": '{"name":"trpc-app","dependencies":{"@trpc/server":"11","drizzle-orm":"0.36"}}\n', "server/trpc.ts": """import { initTRPC, TRPCError } from "@trpc/server";
const t = initTRPC.context<any>().create();
export const createTRPCRouter = t.router;
export const publicProcedure = t.procedure;
export const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.session || !ctx.user) throw new TRPCError({ code: "UNAUTHORIZED" });
  return next({ ctx: { session: ctx.session, user: ctx.user } });
});
export const paidProcedure = t.procedure.use(async ({ ctx, next }) => {
  if (!ctx.session || !ctx.user) throw new TRPCError({ code: "UNAUTHORIZED" });
  if (!(await hasPlan(ctx.session.teamId))) throw new TRPCError({ code: "FORBIDDEN" });
  return next({ ctx: { session: ctx.session, user: ctx.user } });
});
export const timedProcedure = t.procedure.use(async ({ next, path }) => {
  const started = Date.now();
  const result = await next();
  console.log(path, Date.now() - started);
  return result;
});
export const withPermission = (what: string, how: string) =>
  protectedProcedure.use(async ({ ctx, next }) => {
    await checkPermission(ctx, what, how);
    return next();
  });
""", "server/root.ts": """import { createTRPCRouter } from "./trpc";
import { orderRouter } from "./routers/order";
import { nodeRouter } from "./routers/node";
import { botRouter } from "./routers/bot";
export const appRouter = createTRPCRouter({
  order: orderRouter,
  swarm: nodeRouter,
  bot: botRouter,
});
""", "server/find.ts": """import { db } from "./db";
import { orders } from "./schema";
import { eq } from "drizzle-orm";
export const findOrderById = async (orderId: string) => {
  const order = await db.query.orders.findFirst({ where: eq(orders.id, orderId) });
  if (!order) throw new Error("없는 주문");
  return order;
};
""", "server/routers/order.ts": """import { z } from "zod";
import { createTRPCRouter, protectedProcedure } from "../trpc";
import { findOrderById } from "../find";
import { db } from "../db";
export const orderRouter = createTRPCRouter({
  okOne: protectedProcedure
    .input(
      z.object({
        orderId: z.string(),
        Token: z.string().optional(),
      }),
    )
    .query(async ({ input, ctx }) => {
      const order = await findOrderById(input.orderId);
      if (order.project.teamId !== ctx.session.teamId) {
        throw new Error("없는 주문");
      }
      return order;
    }),
  badOne: protectedProcedure.input(z.object({ orderId: z.string() })).query(async ({ input }) => {
    return await findOrderById(input.orderId);
  }),
});
""", "server/routers/node.ts": """import { z } from "zod";
import { createTRPCRouter, withPermission } from "../trpc";
import { readNode } from "../nodes";
export const nodeRouter = createTRPCRouter({
  getNode: withPermission("server", "read")
    .input(z.object({ nodeId: z.string() }))
    .query(async ({ input }) => {
      return await readNode(input.nodeId);
    }),
  watch: withPermission("server", "read").subscription(async function* ({ input, ctx }) {
    yield await readNode(input.nodeId);
  }),
});
""", "tsconfig.json": """{
  // 별칭
  "compilerOptions": { "baseUrl": ".", "paths": { "@/*": ["server/*"] }, },
  "include": ["**/*.ts", "**/*.tsx"]
}
""", "embed/tsconfig.json": '{"compilerOptions": {"baseUrl": ".", "paths": {"@/*": ["src/*"]}}}', "server/helpers/mayRead.ts": """export const mayNotRead = (bot: { team: { members: { userId: string }[] } }, user: { id: string }) =>
  !bot.team.members.some((member) => member.userId === user.id);
""", "server/routers/bot.ts": """import { z } from "zod";
import { createTRPCRouter, paidProcedure, protectedProcedure, timedProcedure } from "../trpc";
import { mayNotRead } from "@/helpers/mayRead";
import { prisma } from "../prisma";
export const botRouter = createTRPCRouter({
  okBot: protectedProcedure.input(z.object({ botId: z.string() })).query(async ({ input: { botId }, ctx: { user } }) => {
    const bot = await prisma.bot.findUnique({ where: { id: botId }, include: { team: { include: { members: true } } } });
    if (!bot || mayNotRead(bot, user)) throw new Error("없는 봇");
    return bot;
  }),
  badLogs: protectedProcedure.input(z.object({ botId: z.string(), logId: z.string() })).query(async ({ input: { botId, logId }, ctx: { user } }) => {
    const bot = await prisma.bot.findUnique({ where: { id: botId }, include: { team: { include: { members: true } } } });
    if (!bot || mayNotRead(bot, user)) throw new Error("없는 봇");
    return prisma.log.findMany({ where: { logId } });
  }),
  paid: paidProcedure.input(z.object({ page: z.number() })).query(async () => prisma.notice.findMany()),
  timed: timedProcedure.input(z.object({ page: z.number() })).query(async () => prisma.notice.findMany()),
});
"""},
}

PATHS = {"/trpc/order.okOne", "/trpc/order.badOne", "/trpc/swarm.getNode", "/trpc/swarm.watch", "/trpc/bot.okBot", "/trpc/bot.badLogs", "/_action/okSaveMemo", "/_action/badSaveMemo", "/api/ok/files/{fileId}", "/api/bad/files/{fileId}"}
SAID = ("IDOR 후보", "소유자 비교는 보이지 않음", "번호가 다르다", "같은 자료(")


def main() -> int:
    bad = []
    with tempfile.TemporaryDirectory(prefix="ca_handed_") as td:
        for name, files in SRC.items():
            for rel, text in files.items():
                p = Path(td) / "src" / name / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                # 윈도우에서 받은 저장소는 줄 끝이 다르다: 결과가 같아야 한다
                p.write_text(text, encoding="utf-8", newline="\r\n" if name == "trpc" else "\n")
        r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(Path(td) / "src"), "--out", str(Path(td) / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r.returncode or "Traceback" in r.stdout + r.stderr:
            print(r.stdout[-1500:], r.stderr[-1500:])
            return 1
        login = {r["path"]: r["auth"] for r in csv.DictReader((Path(td) / "o" / "entries.csv").read_text(encoding="utf-8-sig").splitlines())}
        rows = [c for f in ("candidates.json", "candidates_low.json", "authz_inventory.json") for c in json.loads((Path(td) / "o" / f).read_text(encoding="utf-8")) if c.get("type") == "AUTHZ"]
    n = 0
    for c in rows:
        path, said = c["entry"]["path"], " ".join(c.get("flags") or [])
        want = "/bad/" in path or "/bad" in path or ".bad" in path
        if not want and "/ok" not in path and ".ok" not in path:
            continue
        n += 1
        if want != any(w in said for w in SAID):
            bad.append(f"{c['repo']} {c['entry']['method']} {path} {c['priority']} {c['score']}: {said[:200]}")
        if path == "/reports/bad/docs/:id" and "같은 자료(doc)" not in said:
            bad.append(f"다른 파일의 같은 자료와 견주지 않았다: {said[:200]}")
        if path == "/boards/bad/other/:boardId" and "번호가 다르다: parentId" not in said:
            bad.append(f"확인한 번호와 쓰는 번호를 가르지 못했다: {said[:200]}")
        if path == "/trpc/bot.badLogs" and "번호가 다르다: botId" not in said:
            bad.append(f"풀어 받은 두 번호를 가르지 못했다: {said[:200]}")
    if login.get("/trpc/bot.paid") != "REQUIRED" or login.get("/trpc/bot.timed") in ("REQUIRED", "LIKELY"):
        bad.append(f"그 자리에 적은 확인: paid {login.get('/trpc/bot.paid')} · timed {login.get('/trpc/bot.timed')}")
    if n != 24:
        bad.append(f"판정할 주소 24개를 기대했는데 {n}개: {sorted(c['entry']['path'] for c in rows)}")
    if lost := PATHS - {c["entry"]["path"] for c in rows}:
        bad.append(f"빠진 주소: {sorted(lost)} / 있는 것 {sorted(c['entry']['path'] for c in rows if 'trpc' in c['repo'] or '_action' in c['entry']['path'])}")
    bad += units()
    print("\n".join(bad))
    print(f"넘겨받은 로그인 값: 주소 {n}개와 낱개 확인 가운데 틀린 것 {len(bad)}")
    return bool(bad)


def units() -> list:
    from analyzer.code.configs import _load_jsonc
    from analyzer.code.handed import compares
    from analyzer.code.samedata import table, thing
    bad = []
    got = _load_jsonc('{ // 별칭\n "compilerOptions": { /* 여기 */ "paths": { "@/*": ["./src/*"], }, }, "include": ["**/*.ts", "https://a.b/c"], }')
    if got != {"compilerOptions": {"paths": {"@/*": ["./src/*"]}}, "include": ["**/*.ts", "https://a.b/c"]}:
        bad.append(f"설정 파일의 주석: {got}")
    rows = lambda t: [(i, l) for i, l in enumerate(t.split("\n"), 1)]
    for text, want in (("if (a.ownerId !== user.id) throw new Error()", 1), ("if (a.ownerId === user.id) throw new Error()", 0), ("if (a.ownerId === user.id) { return a }", 1), ("if (a.assignee !== user.id) notify(a)", 0), ("return a.ownerId === user.id", 1),
                       ("if (a.ownerId === id)\n  return left(ERROR)", 0), ("if (\n  a.ownerId !==\n  user.id) throw new Error()", 1)):
        if len(compares(rows(text))) != want:
            bad.append(f"견주기 {text!r}: {compares(rows(text))}")
    # 어느 쪽이든 함수 호출이면 통째로 읽는다
    for text, left, right in (("if (post.author.toString() !== req.user.id) {", "post.author.toString()", "req.user.id"), ("if (ok && getUser(req).id !== post.authorId) {", "getUser(req).id", "post.authorId"),
                              ("if (String(req.user.id) !== String(post.author)) {", "String(req.user.id)", "String(post.author)"), ("if (session.getUser().getId() != post.getUserId()) {", "session.getUser().getId()", "post.getUserId()"),
                              ("if (!seen(a) || find(x, y).owner !== me.id) {", "find(x, y).owner", "me.id"), ("if (!(post.author.id === ctx.user.id)) {", "post.author.id", "ctx.user.id"),
                              ("if ($request->user()->mill_id !== $loom->mill_id) {", "$request->user()->mill_id", "$loom->mill_id"), ("if ($post?->user_id != $me?->id) {", "$post?->user_id", "$me?->id"),
                              ("if (list.stream().anyMatch(x -> x.orgId != me.orgId)) {", "x.orgId", "me.orgId"), ("if (list.stream().anyMatch(x->x.getOrgId() != me.orgId)) {", "x.getOrgId()", "me.orgId"),
                              ("    if request.user.has_perm('gym.manage') and member.gym != request.user.gym:", "member.gym", "request.user.gym:"),
                              ("    if not note or note.owner_id != current_user.id or note.closed:", "note.owner_id", "current_user.id"),
                              ("    if find(a and b).owner != user.id:", "find(a and b).owner", "user.id:")):
        got = [x[:2] for x in compares(rows(text + "\n  throw new Error()"), "$" in text)]
        if got != [(left, right)]:
            bad.append(f"견주기의 양쪽 {text!r}: {got}")
    for recv, name, args, want in (("repo.db.WithContext(ctx)", "Find", [{"text": "&rs"}, {"text": "&model.UserTag{UserID: userID}"}], "usertag"), ("repo.db.WithContext(ctx)", "First", [{"text": "&ch"}, {"text": '"id = ?"'}, {"text": "id"}], ""),
                                   ("repo.db.WithContext(ctx).Model(&model.UserTag{UserID: userID})", "Update", [{"text": '"locked"'}, {"text": "true"}], "usertag"), ("db", "Delete", [{"text": "&model.Star{}"}, {"text": "&model.Star{UserID: u}"}], "star"),
                                   ("prisma.post", "findFirst", [], "post"), ("this.orderRepository", "findOne", [], "order"), ("db.query.mariadb", "findFirst", [], "mariadb"), ("db.update(orders).set({ a })", "where", [], "order"), ("db.select().from(schema.orderItems)", "where", [], "orderitem"),
                                   ("session", "get", [{"text": "Order"}], "order"), ("this.prisma", "get", [], ""), ("Order.objects", "get", [], "order"), ("supabase.from('team_members').select('*')", "eq", [], "teammember")):
        if thing(recv, name, args) != want:
            bad.append(f"자료 이름 {recv}.{name}: {thing(recv, name, args)!r} ≠ {want!r}")
    for sql, want in (("SELECT * FROM shop.orders o WHERE id = ?", "order"), ("UPDATE `coupons` SET used = 1 WHERE id = ?", "coupon"), ("delete from categories where id = 1", "category")):
        if table(sql) != want:
            bad.append(f"표 이름 {sql}: {table(sql)!r} ≠ {want!r}")
    return bad


if __name__ == "__main__":
    sys.exit(main())
