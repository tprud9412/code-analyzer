"""앱 전체에 건 NestJS 가드가 기능마다 붙인 표시(@Allow(Right.X) · @Public())를 읽고 정하는 것을 기능별로 가려 내는가 (analyzer/code/anon.py, auth.py, gateoff.py).

  가드가 걸려 있다고 모두 로그인이 필요한 것이 아니다. 표시가 없으면 그냥 보내는 가드, 표시에 적은 값에 따라 보내는 가드가 있다. 표본은 이 시험을 위해 지어낸 것이다.

  python tests/nest_mark_test.py
"""
from __future__ import annotations

import csv
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
PKG = '{"name":"%s","dependencies":{"@nestjs/core":"10.0.0","@nestjs/common":"10.0.0","@nestjs/graphql":"12.0.0"}}'
MARKS = """import { SetMetadata } from '@nestjs/common';
export const NEED = 'need_rights';
export const Allow = (...rights: Right[]) => SetMetadata(NEED, rights);
export const OPEN_KEY = 'open';
export const Lounge = () => SetMetadata(OPEN_KEY, true);
export enum Right { Open = 'open', ReadBoat = 'read', SinkBoat = 'sink' }
"""
MODULE = """import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { AuthGuard } from './rights.guard';
import { BoatResolver } from './boat.resolver';
import { BoatController } from './boat.controller';
@Module({ controllers: [BoatController], providers: [BoatResolver, { provide: APP_GUARD, useClass: AuthGuard }] })
export class AppModule {}
"""
GUARD = """import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { NEED, OPEN_KEY, Right } from './marks';
@Injectable()
export class AuthGuard implements CanActivate {
  constructor(private reflector: Reflector) {}
  canActivate(context: ExecutionContext): boolean {
%s
  }
}
"""
CONTROLLER = """import { Controller, Delete, Get, Param } from '@nestjs/common';
import { Allow, Lounge, Right } from './marks';
@Controller('boats')
export class BoatController {
  constructor(private boats: BoatService) {}
  @Get(':id') @Allow(Right.ReadBoat)
  one(@Param('id') id: string) { return this.boats.findOne(id); }
  @Get() %s
  all() { return this.boats.find(); }
  @Delete(':id')
  sink(@Param('id') id: string) { return this.boats.delete(id); }
}
"""
RESOLVER = """import { Args, Mutation, Query, Resolver } from '@nestjs/graphql';
import { Allow, Lounge, Right } from './marks';
@Resolver()
export class BoatResolver {
  constructor(private boats: BoatService) {}
  @Mutation() @Allow(Right.SinkBoat)
  sinkBoat(@Args('id') id: string) { return this.boats.delete(id); }
  @Query() %s
  harbour() { return this.boats.find(); }
  @Mutation()
  renameBoat(@Args('id') id: string, @Args('name') name: string) { return this.boats.update(id, { name }); }
}
"""
# 표시가 없으면 지나간다 · 표시에 Open 이 있으면 지나간다
BY_RIGHT = """    const rights = this.reflector.get<Right[]>(NEED, context.getHandler());
    if (!rights || rights.includes(Right.Open)) { return true; }
    const req = context.switchToHttp().getRequest();
    if (!req.user || !rights.some(r => req.user.rights.includes(r))) { throw new ForbiddenException(); }
    return true;"""
# @Lounge() 가 붙은 것만 지나가고 나머지는 모두 로그인
BY_OPEN = """    const open = this.reflector.getAllAndOverride<boolean>(OPEN_KEY, [context.getHandler(), context.getClass()]);
    if (open) { return true; }
    const req = context.switchToHttp().getRequest();
    if (!req.user) { throw new ForbiddenException(); }
    return true;"""


def app(name: str, guard: str, opened: str) -> dict:
    return {"package.json": PKG % name, "src/marks.ts": MARKS, "src/app.module.ts": MODULE, "src/rights.guard.ts": GUARD % guard, "src/boat.controller.ts": CONTROLLER % opened, "src/boat.resolver.ts": RESOLVER % opened}


SRC = {"byright": app("byright", BY_RIGHT, "@Allow(Right.Open)"), "byopen": app("byopen", BY_OPEN, "@Lounge()")}
WANT = {("byright", "GET", "/boats/:id"): "REQUIRED", ("byright", "GET", "/boats"): "PUBLIC", ("byright", "DELETE", "/boats/:id"): "PUBLIC",
        ("byright", "POST", "/graphql#Mutation.sinkBoat"): "REQUIRED", ("byright", "POST", "/graphql#Query.harbour"): "PUBLIC", ("byright", "POST", "/graphql#Mutation.renameBoat"): "UNKNOWN",
        ("byopen", "GET", "/boats/:id"): "REQUIRED", ("byopen", "GET", "/boats"): "PUBLIC", ("byopen", "DELETE", "/boats/:id"): "REQUIRED",
        ("byopen", "POST", "/graphql#Mutation.sinkBoat"): "REQUIRED", ("byopen", "POST", "/graphql#Query.harbour"): "PUBLIC", ("byopen", "POST", "/graphql#Mutation.renameBoat"): "REQUIRED"}
SAID = {("byright", "DELETE", "/boats/:id"): "이 기능에는 붙어 있지 않다", ("byright", "GET", "/boats/:id"): "@Allow(Right.ReadBoat) 를 확인한다"}


def main() -> int:
    td = tmpdir.make("ca_nest_")
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    with open(td / "o" / "entries.csv", encoding="utf-8-sig", newline="") as f:
        rows = {(e["repo"], e["method"], e["path"]): e for e in csv.DictReader(f)}
    bad = [f"{k}: {rows[k]['auth'] if k in rows else '없음'} (맞는 답 {want}) {rows[k]['auth_evidence'][:160] if k in rows else ''}" for k, want in WANT.items()
           if k not in rows or (rows[k]["auth"] if rows[k]["auth"] != "UNPROTECTED" else "PUBLIC") != want]
    bad += [f"{k}: 이유에 '{s}' 가 없다: {rows[k]['auth_evidence'][:160]}" for k, s in SAID.items() if k in rows and s not in rows[k]["auth_evidence"]]
    bad += [f"모르는 주소 {k}" for k in set(rows) - set(WANT)]
    print("\n".join(bad))
    print(f"표시를 읽는 NestJS 가드: 기능 {len(WANT)}개, 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
