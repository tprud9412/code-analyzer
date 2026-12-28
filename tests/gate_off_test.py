"""문이 적혀 있다는 것과 이 요청이 그 문을 지난다는 것은 다르다: 스택마다 막힌 것과 비켜 가는 것을 짝으로 두고 본다

  python tests/gate_off_test.py          python tests/gate_off_test.py boot27      (하나만, 판정을 모두 찍는다)

SRC 의 한 덩이가 파일 하나다 (=== 경로). WANT: 묶음 → {"메서드 주소": (판정, 돌지 않는 검사의 종류)}. 종류가 "" 이면 아무 말도 하지 않아야 한다.
"""
import contextlib, io, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

sys.stdout.reconfigure(encoding="utf-8")
SRC, WANT = {}, {}

# ------------------------------------------------------------------ Spring Security 5: 주소 규칙
SRC["boot27"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:2.7.18'
  implementation 'org.springframework.boot:spring-boot-starter-security:2.7.18' }
=== src/main/resources/application.yml
server:
  servlet:
    context-path: /portal
=== src/main/java/kr/desk/DeskApplication.java
package kr.desk;
@SpringBootApplication
public class DeskApplication { public static void main(String[] a) { SpringApplication.run(DeskApplication.class, a); } }
=== src/main/java/kr/desk/WebSecurity.java
package kr.desk;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
@Configuration
@EnableWebSecurity
public class WebSecurity extends WebSecurityConfigurerAdapter {
  @Override
  protected void configure(HttpSecurity http) throws Exception {
    http.authorizeRequests()
        .antMatchers("/board/**").authenticated()
        .antMatchers("/board/manage/**").hasRole("ADMIN")
        .antMatchers(HttpMethod.GET, "/parts/**").hasRole("BUYER")
        .antMatchers("/ledger/*").hasRole("ADMIN")
        .antMatchers("/export").hasRole("ADMIN")
        .antMatchers("/portal/setting/**").hasRole("ADMIN")
        .anyRequest().permitAll();
  }
}
=== src/main/java/kr/desk/DeskController.java
package kr.desk;
@RestController
public class DeskController {
  private final JdbcTemplate jdbc;
  DeskController(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  @GetMapping("/board/list")
  public List<Map<String, Object>> board() { return jdbc.queryForList("SELECT * FROM board"); }
  @DeleteMapping("/board/manage/{id}")
  public void drop(@PathVariable long id) { jdbc.update("DELETE FROM board WHERE id = ?", id); }
  @GetMapping("/parts/{id}")
  public Map<String, Object> part(@PathVariable long id) { return jdbc.queryForMap("SELECT * FROM part WHERE id = ?", id); }
  @PostMapping("/parts")
  public void addPart(@RequestParam String name) { jdbc.update("INSERT INTO part(name) VALUES (?)", name); }
  @GetMapping("/ledger/{year}")
  public List<Map<String, Object>> ledger(@PathVariable int year) { return jdbc.queryForList("SELECT * FROM ledger WHERE y = ?", year); }
  @GetMapping("/ledger/{year}/lines")
  public List<Map<String, Object>> lines(@PathVariable int year) { return jdbc.queryForList("SELECT * FROM ledger_line WHERE y = ?", year); }
  @GetMapping("/export")
  public List<Map<String, Object>> export() { return jdbc.queryForList("SELECT * FROM member"); }
  @GetMapping("/setting/mail")
  public List<Map<String, Object>> mail() { return jdbc.queryForList("SELECT * FROM mail_setting"); }
}
'''
WANT["boot27"] = {"GET /board/list": ("REQUIRED", ""), "DELETE /board/manage/{id}": ("REQUIRED", "shadowed"), "GET /parts/{id}": ("REQUIRED", ""),
                  "POST /parts": ("PUBLIC", "method-limited"), "GET /ledger/{year}": ("REQUIRED", ""), "GET /ledger/{year}/lines": ("PUBLIC", "one-level"),
                  "GET /export": ("REQUIRED", "trailing-slash"), "GET /setting/mail": ("PUBLIC", "context-path")}

# ------------------------------------------------------------------ Spring Security 6: 메서드에 붙인 표시
_BOOT3 = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.5'
  implementation 'org.springframework.boot:spring-boot-starter-security:3.2.5' }
=== src/main/java/kr/club/ClubApplication.java
package kr.club;
@SpringBootApplication
public class ClubApplication { public static void main(String[] a) { SpringApplication.run(ClubApplication.class, a); } }
=== src/main/java/kr/club/SecurityConfig.java
package kr.club;
@Configuration
@EnableMethodSecurity%s
public class SecurityConfig {
  @Bean
  SecurityFilterChain web(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/login").permitAll().anyRequest().authenticated());
    return http.build();
  }
}
=== src/main/java/kr/club/ClubController.java
package kr.club;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
@RestController
@RequestMapping("/clubs")
public class ClubController {
  private final ClubService clubs;
  ClubController(ClubService clubs) { this.clubs = clubs; }
  @Secured("ROLE_MANAGER")
  @DeleteMapping("/{id}")
  public void remove(@PathVariable long id) { clubs.remove(id); }
  @PreAuthorize("hasRole('MANAGER')")
  @PostMapping("/{id}/lock")
  public void lock(@PathVariable long id) { clubs.remove(id); }
  @PostMapping("/{id}/close")
  public void close(@PathVariable long id) { clubs.close(id); }
  @PostMapping("/sweep")
  public void sweep(@RequestBody List<Long> ids) { clubs.sweep(ids); }
}
=== src/main/java/kr/club/ClubService.java
package kr.club;
import org.springframework.security.access.prepost.PreAuthorize;
@Service
public class ClubService {
  private final JdbcTemplate jdbc;
  ClubService(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  public void remove(long id) { jdbc.update("DELETE FROM club WHERE id = ?", id); }
  @PreAuthorize("hasRole('MANAGER')")
  public void close(long id) { jdbc.update("UPDATE club SET closed = 1 WHERE id = ?", id); }
  public void sweep(List<Long> ids) { for (long id : ids) { close(id); } }
}
'''
SRC["boot3"], SRC["boot3on"] = _BOOT3 % "", _BOOT3 % "(securedEnabled = true)"
WANT["boot3"] = {"DELETE /clubs/{id}": ("REQUIRED", "method-security-off"), "POST /clubs/{id}/lock": ("REQUIRED", ""), "POST /clubs/{id}/close": ("REQUIRED", ""),
                 "POST /clubs/sweep": ("REQUIRED", "self-invocation")}
WANT["boot3on"] = {"DELETE /clubs/{id}": ("REQUIRED", "")}

# ------------------------------------------------------------------ 스프링 인터셉터 · 서블릿 컨테이너
SRC["mvc"] = r'''
=== pom.xml
<project><artifactId>lib-web</artifactId><dependencies><dependency><groupId>org.springframework</groupId><artifactId>spring-webmvc</artifactId><version>5.3.30</version></dependency></dependencies></project>
=== src/main/java/kr/lib/WebConfig.java
package kr.lib;
@Configuration
public class WebConfig implements WebMvcConfigurer {
  @Override
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(new LoginInterceptor()).addPathPatterns("/staff/**").excludePathPatterns("/staff/notice/**");
    registry.addInterceptor(new TimingInterceptor()).addPathPatterns("/**");
  }
}
=== src/main/java/kr/lib/LoginInterceptor.java
package kr.lib;
public class LoginInterceptor implements HandlerInterceptor {
  @Override
  public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object h) throws Exception {
    if (req.getSession().getAttribute("LOGIN_USER") == null) { res.sendRedirect("/login"); return false; }
    return true;
  }
}
=== src/main/java/kr/lib/TimingInterceptor.java
package kr.lib;
public class TimingInterceptor implements HandlerInterceptor {
  @Override
  public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object h) { req.setAttribute("at", System.nanoTime()); return true; }
}
=== src/main/java/kr/lib/StaffController.java
package kr.lib;
@Controller
@RequestMapping("/staff")
public class StaffController {
  @Autowired private JdbcTemplate jdbc;
  @GetMapping("/loans")
  @ResponseBody
  public List<Map<String, Object>> loans() { return jdbc.queryForList("SELECT * FROM loan"); }
  @GetMapping("/notice/all")
  @ResponseBody
  public List<Map<String, Object>> notice() { return jdbc.queryForList("SELECT * FROM notice"); }
}
'''
WANT["mvc"] = {"GET /staff/loans": ("REQUIRED", ""), "GET /staff/notice/all": ("PUBLIC", "")}
SRC["webxml"] = r'''
=== pom.xml
<project><artifactId>ware</artifactId><packaging>war</packaging></project>
=== src/main/webapp/WEB-INF/web.xml
<web-app>
  <servlet><servlet-name>stock</servlet-name><servlet-class>kr.ware.StockServlet</servlet-class></servlet>
  <servlet-mapping><servlet-name>stock</servlet-name><url-pattern>/desk/stock</url-pattern></servlet-mapping>
  <servlet><servlet-name>price</servlet-name><servlet-class>kr.ware.PriceServlet</servlet-class></servlet>
  <servlet-mapping><servlet-name>price</servlet-name><url-pattern>/office/price</url-pattern></servlet-mapping>
  <servlet><servlet-name>notice</servlet-name><servlet-class>kr.ware.NoticeServlet</servlet-class></servlet>
  <servlet-mapping><servlet-name>notice</servlet-name><url-pattern>/notice</url-pattern></servlet-mapping>
  <security-constraint>
    <web-resource-collection><web-resource-name>no trace</web-resource-name><url-pattern>/*</url-pattern><http-method>TRACE</http-method><http-method>PUT</http-method></web-resource-collection>
    <auth-constraint/>
  </security-constraint>
  <security-constraint>
    <web-resource-collection><web-resource-name>desk</web-resource-name><url-pattern>/desk/*</url-pattern><http-method>GET</http-method></web-resource-collection>
    <auth-constraint><role-name>clerk</role-name></auth-constraint>
  </security-constraint>
  <security-constraint>
    <web-resource-collection><web-resource-name>office</web-resource-name><url-pattern>/office/*</url-pattern></web-resource-collection>
    <auth-constraint><role-name>clerk</role-name></auth-constraint>
  </security-constraint>
  <login-config><auth-method>FORM</auth-method></login-config>
</web-app>
=== src/main/java/kr/ware/StockServlet.java
package kr.ware;
public class StockServlet extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException { res.getWriter().print(new StockDao().findAll()); }
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { new StockDao().updateCount(req.getParameter("id"), req.getParameter("n")); }
}
=== src/main/java/kr/ware/NoticeServlet.java
package kr.ware;
public class NoticeServlet extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException { res.getWriter().print(new StockDao().notices()); }
}
=== src/main/java/kr/ware/PriceServlet.java
package kr.ware;
public class PriceServlet extends HttpServlet {
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { new StockDao().updatePrice(req.getParameter("id"), req.getParameter("won")); }
}
'''
WANT["webxml"] = {"GET /desk/stock": ("REQUIRED", ""), "POST /desk/stock": ("UNKNOWN", "method-limited"), "POST /office/price": ("REQUIRED", ""),
                  "GET /notice": ("UNKNOWN", "")}                                                   # 아무도 못 쓰게 막아 둔 메서드(TRACE)는 로그인 관문이 아니다

# ------------------------------------------------------------------ .NET · NestJS: 표시가 표시를 이긴다, 표시를 읽는 것이 없다
SRC["dotnet"] = r'''
=== Desk.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
=== Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
=== Controllers/OfficeBase.cs
using Microsoft.AspNetCore.Authorization;
[AllowAnonymous]
public abstract class OfficeBase : ControllerBase { }
=== Controllers/RoomsController.cs
using Microsoft.AspNetCore.Authorization;
[ApiController]
[Route("rooms")]
public class RoomsController : OfficeBase
{
    private readonly RoomDb _db;
    public RoomsController(RoomDb db) { _db = db; }
    [Authorize(Roles = "Manager")]
    [HttpDelete("{id}")]
    public async Task<IActionResult> Remove(int id) { _db.Rooms.Remove(await _db.Rooms.FindAsync(id)); await _db.SaveChangesAsync(); return NoContent(); }
}
=== Controllers/KeysController.cs
using Microsoft.AspNetCore.Authorization;
[ApiController]
[Route("keys")]
[Authorize(Roles = "Manager")]
public class KeysController : ControllerBase
{
    private readonly RoomDb _db;
    public KeysController(RoomDb db) { _db = db; }
    [HttpDelete("{id}")]
    public async Task<IActionResult> Remove(int id) { _db.Keys.Remove(await _db.Keys.FindAsync(id)); await _db.SaveChangesAsync(); return NoContent(); }
}
'''
WANT["dotnet"] = {"DELETE /rooms/{id}": ("PUBLIC", "allow-anonymous-wins"), "DELETE /keys/{id}": ("REQUIRED", "")}
SRC["nest"] = r'''
=== package.json
{"name": "seat-api", "dependencies": {"@nestjs/core": "10.3.0"}}
=== src/main.ts
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }
bootstrap();
=== src/app.module.ts
import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { TokenGuard } from './token.guard';
import { LevelGuard } from './level.guard';
import { SeatController } from './seat.controller';
import { HallController } from './hall.controller';
@Module({ controllers: [SeatController, HallController], providers: [{ provide: APP_GUARD, useClass: TokenGuard }, { provide: APP_GUARD, useClass: LevelGuard }] })
export class AppModule {}
=== src/token.guard.ts
import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
@Injectable()
export class TokenGuard implements CanActivate {
  constructor(private readonly jwt: JwtService) {}
  canActivate(ctx: ExecutionContext) {
    const req = ctx.switchToHttp().getRequest();
    const token = (req.headers.authorization || '').split(' ')[1];
    if (!token) throw new UnauthorizedException();
    req.user = this.jwt.verify(token);
    return true;
  }
}
=== src/level.guard.ts
import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { LEVEL } from './level.decorator';
@Injectable()
export class LevelGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}
  canActivate(ctx: ExecutionContext) {
    const want = this.reflector.get<string>(LEVEL, ctx.getHandler());
    if (!want) return true;
    return ctx.switchToHttp().getRequest().user.level === want;
  }
}
=== src/level.decorator.ts
import { SetMetadata } from '@nestjs/common';
export const LEVEL = 'level';
export const NeedLevel = (level: string) => SetMetadata(LEVEL, level);
=== src/seat.controller.ts
import { Controller, Delete, Param } from '@nestjs/common';
import { NeedLevel } from './level.decorator';
@Controller('seats')
export class SeatController {
  constructor(private readonly repo: SeatRepository) {}
  @NeedLevel('admin')
  @Delete(':id')
  remove(@Param('id') id: string) { return this.repo.delete(id); }
}
=== src/hall.controller.ts
import { Controller, Delete, Param } from '@nestjs/common';
import { NeedLevel } from './level.decorator';
@NeedLevel('admin')
@Controller('halls')
export class HallController {
  constructor(private readonly repo: HallRepository) {}
  @Delete(':id')
  remove(@Param('id') id: string) { return this.repo.delete(id); }
}
'''
WANT["nest"] = {"DELETE /seats/:id": ("REQUIRED", ""), "DELETE /halls/:id": ("REQUIRED", "mark-on-class")}

# 데코레이터를 만드는 함수가 설정이 틀렸을 때 내는 예외는 요청을 막는 것이 아니다. 안쪽에서 로그인을 확인하면 막는 것이다
SRC["pybuild"] = r'''
=== requirements.txt
flask==3.0
=== app.py
import functools

from flask import Flask, abort, request, session

app = Flask(__name__)


def with_backup(*, domain=None, id_param=None, domain_fn=None):
    if (domain is None) == (domain_fn is None):
        raise ValueError("exactly one of domain or domain_fn")

    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            try:
                keep(domain, kwargs.get(id_param or ""))
            except OSError as err:
                print(err)
            return func(*args, **kwargs)
        return wrapper
    return decorator


def role_needed(*roles):
    if not roles:
        raise ValueError("roles")

    def decorator(func):
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if session.get("user") is None:
                abort(401)
            if session["role"] not in roles:
                abort(403)
            return func(*args, **kwargs)
        return wrapper
    return decorator


def keep(domain, name):
    return domain, name


@app.post("/areas/<id>")
@with_backup(domain="area", id_param="id")
def set_area(id):
    return request.form["name"]


@app.post("/zones/<id>")
@role_needed("admin")
def set_zone(id):
    return request.form["name"]
'''
WANT["pybuild"] = {"POST /areas/<id>": ("UNKNOWN", ""), "POST /zones/<id>": ("REQUIRED", "")}

SRC["jsbuild"] = r'''
=== package.json
{"name": "jsbuild", "dependencies": {"express": "4.19.2", "jsonwebtoken": "9.0.0"}}
=== src/trace.js
module.exports = function withTrace(opts) {
  if (!opts || !opts.name) throw new Error('name is required');
  return (req, res, next) => {
    req.trace = opts.name + Date.now();
    next();
  };
};
=== src/login.js
const jwt = require('jsonwebtoken');
module.exports = function withLogin(opts) {
  if (!opts || !opts.secret) throw new Error('secret is required');
  return (req, res, next) => {
    const token = (req.headers.authorization || '').split(' ')[1];
    if (!token) return res.status(401).end();
    req.user = jwt.verify(token, opts.secret);
    next();
  };
};
=== src/app.js
const express = require('express');
const withTrace = require('./trace');
const withLogin = require('./login');
const app = express();
app.post('/areas/:id', withTrace({ name: 'area' }), (req, res) => res.json({ id: req.params.id }));
app.post('/zones/:id', withLogin({ secret: process.env.SECRET }), (req, res) => res.json({ id: req.params.id }));
app.listen(3000);
'''
WANT["jsbuild"] = {"POST /areas/:id": ("UNKNOWN", ""), "POST /zones/:id": ("REQUIRED", "")}

# ------------------------------------------------------------------ Next.js · Express
SRC["next"] = r'''
=== package.json
{"name": "studio", "dependencies": {"next": "15.1.0"}}
=== app/desk/layout.tsx
import { redirect } from 'next/navigation';
import { getSession } from '../../lib/session';
export default async function DeskLayout({ children }) {
  const s = await getSession();
  if (!s) redirect('/login');
  return <main>{children}</main>;
}
=== lib/session.ts
import { cookies } from 'next/headers';
export async function getSession() { const sid = (await cookies()).get('sid')?.value; return sid ? prisma.session.findUnique({ where: { sid } }) : null; }
=== lib/guard.ts
import { getSession } from './session';
export function forStaff(handler) {
  return async (req, ctx) => {
    const s = await getSession();
    if (!s) return new Response('login required', { status: 401 });
    return handler(req, ctx);
  };
}
=== lib/db.ts
import { PrismaClient } from '@prisma/client';
export const prisma = new PrismaClient();
=== app/desk/bookings/export/route.ts
import { prisma } from '../../../../lib/db';
export async function GET() { return Response.json(await prisma.booking.findMany()); }
=== app/desk/invoices/export/route.ts
import { prisma } from '../../../../lib/db';
import { forStaff } from '../../../../lib/guard';
export const GET = forStaff(async () => Response.json(await prisma.invoice.findMany()));
'''
WANT["next"] = {"GET /desk/bookings/export": ("UNKNOWN", "layout-only"), "GET /desk/invoices/export": ("REQUIRED", "")}
_NEXT_MW = r'''
=== package.json
{"name": "%s", "dependencies": {"next": "14.2.3"}}
=== %s
import { NextResponse } from 'next/server';
import { getToken } from 'next-auth/jwt';
export async function middleware(req) {
  const member = await getToken({ req });
  if (!member) return NextResponse.redirect(new URL('/login', req.url));
  return NextResponse.next();
}
export const config = { matcher: ['/api/:path*'] };
=== src/lib/db.ts
import { PrismaClient } from '@prisma/client';
export const prisma = new PrismaClient();
=== src/app/api/drivers/route.ts
import { prisma } from '../../../lib/db';
export async function GET() { return Response.json(await prisma.driver.findMany()); }
'''
SRC["nextout"], SRC["nextin"] = _NEXT_MW % ("fleet", "middleware.ts"), _NEXT_MW % ("fleet", "src/middleware.ts")
WANT["nextout"], WANT["nextin"] = {"GET /api/drivers": ("UNKNOWN", "middleware-place")}, {"GET /api/drivers": ("REQUIRED", "")}
SRC["express"] = r'''
=== package.json
{"name": "farm-api", "dependencies": {"express": "4.19.2", "jsonwebtoken": "9.0.2"}}
=== gate.js
const jwt = require('jsonwebtoken');
function needToken(req, res, next) {
  try {
    req.user = jwt.verify(req.get('authorization'), process.env.KEY);
  } catch (e) {
    return res.status(401).json({ message: 'login' });
  }
  next();
}
function officeOnly(req, res, next) {
  if (req.path.startsWith('/v1/office/') && req.user.kind !== 'office') return res.status(403).json({ message: 'office only' });
  next();
}
module.exports = { needToken, officeOnly };
=== app.js
const express = require('express');
const { Pool } = require('pg');
const { needToken, officeOnly } = require('./gate');
const app = express();
const db = new Pool();
app.use('/v1', needToken, officeOnly);
app.get('/v1/office/payroll', async (req, res) => { res.json((await db.query('SELECT * FROM payroll')).rows); });
app.get('/v1/crops', async (req, res) => { res.json((await db.query('SELECT * FROM crop')).rows); });
app.listen(3000);
'''
WANT["express"] = {"GET /v1/office/payroll": ("REQUIRED", "mount-path"), "GET /v1/crops": ("REQUIRED", "")}

# ------------------------------------------------------------------ Django REST · FastAPI
SRC["drf"] = r'''
=== requirements.txt
Django==5.2
djangorestframework==3.16.0
=== shop/settings.py
MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware", "django.contrib.auth.middleware.AuthenticationMiddleware",
              "django.contrib.auth.middleware.LoginRequiredMiddleware"]
ROOT_URLCONF = "shop.urls"
=== shop/models.py
from django.db import models


class Ticket(models.Model):
    title = models.CharField(max_length=80)
    buyer = models.ForeignKey("auth.User", on_delete=models.CASCADE)
=== shop/perms.py
from rest_framework.permissions import BasePermission


class IsBuyer(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.buyer_id == request.user.id
=== shop/views.py
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from rest_framework.generics import GenericAPIView, ListAPIView
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import Ticket
from .perms import IsBuyer


def board(request):
    return JsonResponse({"n": Ticket.objects.count()})


class OpenList(ListAPIView):
    queryset = Ticket.objects.all()


class MineList(ListAPIView):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Ticket.objects.filter(buyer=self.request.user)


class Peek(APIView):
    permission_classes = [IsAuthenticated, IsBuyer]

    def get(self, request, pk):
        return Response({"title": get_object_or_404(Ticket, pk=pk).title})


class Show(GenericAPIView):
    queryset = Ticket.objects.all()
    permission_classes = [IsAuthenticated, IsBuyer]

    def get(self, request, pk):
        return Response({"title": self.get_object().title})
=== shop/urls.py
from django.urls import path
from . import views

urlpatterns = [
    path("board/", views.board),
    path("tickets/", views.OpenList.as_view()),
    path("tickets/mine/", views.MineList.as_view()),
    path("tickets/<int:pk>/peek/", views.Peek.as_view()),
    path("tickets/<int:pk>/", views.Show.as_view()),
]
'''
WANT["drf"] = {"ANY /board": ("REQUIRED", ""), "GET /tickets": ("UNKNOWN", "drf-middleware"), "ANY /tickets/mine": ("REQUIRED", ""),
               "GET /tickets/<int:pk>/peek": ("REQUIRED", "object-check"), "GET /tickets/<int:pk>": ("REQUIRED", "")}
SRC["fastapi"] = r'''
=== requirements.txt
fastapi==0.110
=== hr/__init__.py
=== hr/main.py
from fastapi import Depends, FastAPI
from . import rooms, wages
from .who import current_staff

app = FastAPI(dependencies=[Depends(current_staff)])
app.include_router(rooms.router, prefix="/rooms")
app.mount("/wages", wages.sub)
=== hr/who.py
from fastapi import Header, HTTPException


def current_staff(authorization: str = Header(None)):
    if authorization not in STAFF:
        raise HTTPException(status_code=401)
    return STAFF[authorization]
=== hr/rooms.py
from fastapi import APIRouter
from .store import rows

router = APIRouter()


@router.get("/free")
def free():
    return rows("SELECT * FROM room")
=== hr/wages.py
from fastapi import FastAPI
from .store import rows

sub = FastAPI()


@sub.get("/slips/{month}")
def slips(month: str):
    return rows("SELECT * FROM wage WHERE month = ?", month)
=== hr/store.py
import sqlite3


def rows(sql, *args):
    return sqlite3.connect("hr.db").execute(sql, args).fetchall()
'''
WANT["fastapi"] = {"GET /rooms/free": ("REQUIRED", ""), "GET /wages/slips/{month}": ("UNKNOWN", "sub-app")}

# ------------------------------------------------------------------ Rails · Laravel
SRC["rails"] = r'''
=== Gemfile
gem "rails", "~> 7.1"
=== config/application.rb
module Farm; class Application < Rails::Application; end; end
=== config/routes.rb
Rails.application.routes.draw do
  resources :herds, only: [:index, :destroy]
  resources :feeds, only: [:index, :destroy]
end
=== app/controllers/application_controller.rb
class ApplicationController < ActionController::Base
  before_action :need_login

  def need_login
    redirect_to "/login" unless session[:user_id]
  end
end
=== app/controllers/herds_controller.rb
class HerdsController < ApplicationController
  before_action :need_login, only: [:index]

  def index
    render json: Herd.all
  end

  def destroy
    Herd.find(params[:id]).destroy
    head :no_content
  end
end
=== app/controllers/feeds_controller.rb
class FeedsController < ApplicationController
  def index
    render json: Feed.all
  end

  def destroy
    Feed.find(params[:id]).destroy
    head :no_content
  end
end
'''
WANT["rails"] = {"GET /herds": ("REQUIRED", ""), "DELETE /herds/{id}": ("UNKNOWN", "callback-replaced"), "DELETE /feeds/{id}": ("REQUIRED", "")}

# ------------------------------------------------------------------ Go: 미들웨어를 거는 차례
SRC["echo"] = r'''
=== go.mod
module kr.example/ferry
require github.com/labstack/echo/v4 v4.11.4
=== main.go
package main

import (
	"database/sql"
	"net/http"

	"github.com/labstack/echo/v4"
)

type server struct{ db *sql.DB }

func needKey(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		if c.Request().Header.Get("Authorization") != os.Getenv("DOCK_KEY") {
			return echo.NewHTTPError(http.StatusUnauthorized)
		}
		return next(c)
	}
}

func (s *server) boats(c echo.Context) error {
	rows, _ := s.db.Query("SELECT * FROM boat")
	return c.JSON(200, rows)
}

func (s *server) drop(c echo.Context) error {
	s.db.Exec("DELETE FROM boat WHERE id = $1", c.Param("id"))
	return c.NoContent(204)
}

func (s *server) rename(c echo.Context) error {
	s.db.Exec("UPDATE boat SET name = $1 WHERE id = $2", c.FormValue("name"), c.Param("id"))
	return c.NoContent(204)
}

func main() {
	e := echo.New()
	s := &server{}
	e.GET("/boats", s.boats)
	dock := e.Group("/dock")
	dock.DELETE("/boats/:id", s.drop)
	dock.Use(needKey)
	dock.PUT("/boats/:id", s.rename)
	e.Start(":8080")
}
'''
WANT["echo"] = {"GET /boats": ("UNKNOWN", ""), "DELETE /dock/boats/{id}": ("UNKNOWN", "late-use"), "PUT /dock/boats/{id}": ("REQUIRED", "")}

# ------------------------------------------------------------------ 프록시: 옆 주소에는 있는데 이 주소는 비켜 간다
_APP = r'''
=== web/requirements.txt
flask==3.0
=== web/app.py
from flask import Flask, jsonify
import sqlite3

app = Flask(__name__)


def rows(sql, *a):
    return jsonify(sqlite3.connect("a.db").execute(sql, a).fetchall())


@app.get("/office/list")
def office_list():
    return rows("SELECT * FROM staff")


@app.get("/office/list/<day>.csv")
def office_csv(day):
    return rows("SELECT * FROM staff WHERE day = ?", day)


@app.get("/shop/list")
def shop_list():
    return rows("SELECT * FROM item")
'''
SRC["nginx"] = _APP + r'''
=== proxy/Dockerfile
FROM nginx:1.25
=== proxy/conf.d/web.conf
server {
    listen 80;
    location /office/ {
        auth_basic "office";
        auth_basic_user_file /etc/nginx/users;
        proxy_pass http://web:5000;
    }
    location ~* \.(css|js|csv)$ {
        proxy_pass http://web:5000;
    }
    location / {
        try_files $uri @web;
    }
    location @web {
        proxy_pass http://web:5000;
    }
}
'''
WANT["nginx"] = {"GET /office/list": ("REQUIRED", ""), "GET /office/list/<day>.csv": ("UNKNOWN", "way-sibling"), "GET /shop/list": ("UNKNOWN", "")}
SRC["apache"] = _APP + r'''
=== proxy/Dockerfile
FROM httpd:2.4
=== proxy/conf/httpd-vhosts.conf
<VirtualHost *:80>
    ServerName desk.example.kr
    ProxyPass        /shop !
    ProxyPass        / http://web:5000/
    ProxyPassReverse / http://web:5000/
    <Location /office>
        AuthType Basic
        AuthName "office"
        AuthUserFile /etc/httpd/users
        Require valid-user
    </Location>
    <LocationMatch "\.csv$">
        Require all granted
    </LocationMatch>
</VirtualHost>
'''
WANT["apache"] = {"GET /office/list": ("REQUIRED", ""), "GET /office/list/<day>.csv": ("UNKNOWN", "way-sibling"), "GET /shop/list": ("UNKNOWN", "")}
SRC["traefik"] = _APP + r'''
=== edge/docker-compose.yml
services:
  traefik:
    image: traefik:v3.0
    command: ["--entrypoints.web.address=:80", "--entrypoints.web.http.middlewares=staff@docker"]
  web:
    image: registry.example.kr/web:1
    labels:
      - traefik.http.routers.w.rule=Host(`a.example.kr`)
      - traefik.http.routers.w.entrypoints=web
      - traefik.http.middlewares.staff.forwardauth.address=http://sso:9000/check
'''
WANT["traefik"] = {"GET /office/list": ("REQUIRED", ""), "GET /shop/list": ("REQUIRED", "")}
# 앱 앞의 프록시에서만 확인하는데, 앱의 포트도 같이 열려 있다
_COMPOSE = r'''
=== web/docker-compose.yml
services:
  proxy:
    image: nginx:1.25
    ports: ["80:80"]
  app:
    build: .
    %s
=== web/site.conf
server {
    listen 80;
    location / {
        auth_basic "all";
        auth_basic_user_file /etc/nginx/users;
        proxy_pass http://app:5000;
    }
}
'''
SRC["portopen"], SRC["portshut"] = _APP + _COMPOSE % 'ports: ["5000:5000"]', _APP + _COMPOSE % 'ports: ["127.0.0.1:5000:5000"]'
WANT["portopen"], WANT["portshut"] = {"GET /office/list": ("UNKNOWN", "way-direct")}, {"GET /office/list": ("REQUIRED", "")}
SRC["ingress"] = _APP + r'''
=== deploy/web.yaml
apiVersion: v1
kind: Service
metadata: {name: web}
spec:
  selector: {app: web}
  ports: [{port: 80, targetPort: 5000}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations: {nginx.ingress.kubernetes.io/auth-url: "http://sso/check"}
spec:
  rules:
    - host: a.example.kr
      http:
        paths:
          - {path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}
=== deploy/web-shop.yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web-shop}
spec:
  rules:
    - host: a.example.kr
      http:
        paths:
          - {path: /shop, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}
'''
WANT["ingress"] = {"GET /office/list": ("REQUIRED", ""), "GET /shop/list": ("UNKNOWN", "way-sibling")}
SRC["istio"] = _APP + r'''
=== deploy/web.yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: web}
spec:
  template:
    metadata: {labels: {app: web}}
    spec: {containers: [{name: web, image: registry.example.kr/web:1}]}
---
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata: {name: web-jwt}
spec:
  selector: {matchLabels: {app: web}}
  jwtRules: [{issuer: "https://sso.example.kr", jwksUri: "https://sso.example.kr/jwks"}]
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: web-office}
spec:
  selector: {matchLabels: {app: web}}
  action: ALLOW
  rules:
    - from: [{source: {requestPrincipals: ["*"]}}]
      to: [{operation: {paths: ["/office/*"]}}]
    - to: [{operation: {paths: ["/shop/*"]}}]
'''
WANT["istio"] = {"GET /office/list": ("REQUIRED", ""), "GET /shop/list": ("UNKNOWN", "mesh-open")}
SRC["kong"] = _APP + r'''
=== edge/kong.yml
_format_version: "3.0"
consumers:
  - username: guest
services:
  - name: web
    url: http://web:5000
    routes:
      - name: office
        paths: ["/office"]
        strip_path: false
        plugins:
          - {name: key-auth, config: {anonymous: guest}}
      - name: shop
        paths: ["/shop"]
        strip_path: false
        plugins:
          - {name: key-auth}
'''
WANT["kong"] = {"GET /office/list": ("UNKNOWN", "way-anonymous"), "GET /shop/list": ("REQUIRED", "")}
SRC["scg"] = r'''
=== gw/build.gradle
dependencies { implementation 'org.springframework.cloud:spring-cloud-starter-gateway:4.1.0' }
=== gw/src/main/resources/application.yml
spring:
  cloud:
    gateway:
      routes:
        - id: point
          uri: http://point-api:8080
          predicates: [Path=/point/**]
=== gw/src/main/java/kr/gw/GwApplication.java
package kr.gw;
@SpringBootApplication
public class GwApplication { public static void main(String[] a) { SpringApplication.run(GwApplication.class, a); } }
=== gw/src/main/java/kr/gw/WhoFilter.java
package kr.gw;
@Component
public class WhoFilter implements GlobalFilter {
  private static final String WHO = "X-User-Id";
  private static final String KIND = "X-User-Role";
  public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
    ServerHttpRequest.Builder next = exchange.getRequest().mutate().headers(h -> h.remove(WHO));
    String token = exchange.getRequest().getHeaders().getFirst("Authorization");
    if (token != null) {
      Claims c = Tokens.read(token);
      next.header(WHO, c.getSubject());
      next.header(KIND, c.get("role", String.class));
    }
    return chain.filter(exchange.mutate().request(next.build()).build());
  }
}
=== point-api/build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.5' }
=== point-api/src/main/java/kr/point/PointApplication.java
package kr.point;
@SpringBootApplication
public class PointApplication { public static void main(String[] a) { SpringApplication.run(PointApplication.class, a); } }
=== point-api/src/main/java/kr/point/PointController.java
package kr.point;
@RestController
@RequestMapping("/point")
public class PointController {
  private final JdbcTemplate jdbc;
  PointController(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  @GetMapping("/mine")
  public List<Map<String, Object>> mine(@RequestHeader("X-User-Id") long userId) { return jdbc.queryForList("SELECT * FROM point WHERE user_id = ?", userId); }
  @PostMapping("/give")
  public void give(@RequestHeader(name = "X-User-Role", defaultValue = "GUEST") String role, @RequestParam long to, @RequestParam int amount) {
    if (!"ADMIN".equals(role)) { throw new ResponseStatusException(HttpStatus.FORBIDDEN); }
    jdbc.update("INSERT INTO point(user_id, amount) VALUES (?, ?)", to, amount);
  }
}
'''
WANT["scg"] = {"GET /point/mine": ("UNKNOWN", ""), "POST /point/give": ("UNKNOWN", "way-header")}

# ------------------------------------------------------------------ 서버리스 · PHP
SRC["sam"] = r'''
=== template.yaml
Transform: AWS::Serverless-2016-10-31
Resources:
  Api:
    Type: AWS::Serverless::Api
    Properties:
      StageName: prod
      Auth: {DefaultAuthorizer: Pool, Authorizers: {Pool: {UserPoolArn: !GetAtt Users.Arn}}}
  ListFn:
    Type: AWS::Serverless::Function
    Properties:
      Handler: src/coupons.list
      Runtime: nodejs20.x
      Events:
        Get: {Type: Api, Properties: {RestApiId: !Ref Api, Path: /coupons, Method: get}}
  GiveFn:
    Type: AWS::Serverless::Function
    Properties:
      Handler: src/coupons.give
      Runtime: nodejs20.x
      Events:
        Post: {Type: Api, Properties: {RestApiId: !Ref Api, Path: /coupons, Method: post, Auth: {Authorizer: NONE}}}
=== package.json
{"name": "coupons"}
=== src/coupons.js
const { DynamoDBDocumentClient, ScanCommand, PutCommand } = require('@aws-sdk/lib-dynamodb');
const db = DynamoDBDocumentClient.from({});
exports.list = async () => ({ statusCode: 200, body: JSON.stringify(await db.send(new ScanCommand({ TableName: 'coupon' }))) });
exports.give = async (event) => {
  const { to, amount } = JSON.parse(event.body);
  await db.send(new PutCommand({ TableName: 'coupon', Item: { to, amount } }));
  return { statusCode: 201 };
};
'''
WANT["sam"] = {"GET /coupons": ("REQUIRED", ""), "POST /coupons": ("UNKNOWN", "way-anonymous")}
_PHP = r'''
=== site/composer.json
{"name": "kr/site"}
=== site/public/desk/.htaccess
AuthType Basic
AuthName "desk"
AuthUserFile /etc/users
Require valid-user
=== site/public/desk/orders.php
<?php
$db = new mysqli('db', 'u', 'p', 'shop');
echo json_encode($db->query('SELECT * FROM orders')->fetch_all());
'''
SRC["phpnginx"] = _PHP + r'''
=== infra/nginx/site.conf
server {
    listen 80;
    root /var/www/site/public;
    location ~ \.php$ {
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass php:9000;
    }
}
'''
SRC["phpapache"] = _PHP + "\n=== site/Dockerfile\nFROM php:8.2-apache\nCOPY public/ /var/www/html/\n"
SRC["prepend"] = r'''
=== Dockerfile
FROM php:8.2-apache
COPY docker/app.ini /usr/local/etc/php/conf.d/app.ini
=== docker/app.ini
display_errors = Off
auto_prepend_file = "/var/www/lib/guard.php"
=== lib/guard.php
<?php
session_start();
if (empty($_SESSION['user_id'])) {
    header('Location: /login');
    exit;
}
=== public/orders.php
<?php
$db = new mysqli('db', 'u', 'p', 'shop');
echo json_encode($db->query('SELECT * FROM orders')->fetch_all());
'''
WANT["phpnginx"], WANT["phpapache"] = {"ANY /desk/orders.php": ("UNKNOWN", "htaccess-ignored")}, {"ANY /desk/orders.php": ("LIKELY", "")}
WANT["prepend"] = {"ANY /orders.php": ("REQUIRED", "")}
# 개발용 nginx 설정(vagrant)뿐이면 운영도 nginx 라고 말하지 않는다
SRC["phpvagrant"] = _PHP + '''
=== site/vagrant/nginx.conf
server {
    listen 80;
    root /vagrant/public;
    location ~ \\.php$ { fastcgi_pass php:9000; }
}
'''
WANT["phpvagrant"] = {"ANY /desk/orders.php": ("LIKELY", "")}
# 폴더를 닫아 둔 .htaccess: 프레임워크의 기능은 맨 앞의 index.php 가 부르므로 상관없다. <Files…> 안의 줄은 그 이름의 파일만 닫는다
_FOLDER = r'''
=== index.php
<?php
define('BASEPATH', 'system/');
require_once BASEPATH . 'core/CodeIgniter.php';
=== application/.htaccess
<IfModule authz_core_module>
    Require all denied
</IfModule>
<IfModule !authz_core_module>
    Deny from all
</IfModule>
=== application/controllers/Notes.php
<?php
class Notes extends CI_Controller {
    public function drop($id) {
        $this->db->delete('notes', array('id' => $id));
    }
}
=== tools/.htaccess
<FilesMatch "\.(sql|log)$">
    Require all denied
</FilesMatch>
<Files "close.php">
    AuthType Basic
    Require valid-user
</Files>
=== tools/clean.php
<?php
$db = new mysqli('db', 'u', 'p', 'shop');
$db->query('DELETE FROM notes');
=== tools/close.php
<?php
$db = new mysqli('db', 'u', 'p', 'shop');
$db->query('DELETE FROM days');
'''
SRC["phpfolder"] = _FOLDER + "\n=== Dockerfile\nFROM php:8.2-apache\nCOPY . /var/www/html/\n"
SRC["phpfoldernginx"] = _FOLDER + "\n=== docker/nginx.conf\nserver {\n    listen 80;\n    root /var/www/html;\n    location ~ \\.php$ { fastcgi_pass php:9000; }\n}\n"
WANT["phpfolder"] = {"ANY /notes/drop": ("UNKNOWN", ""), "ANY /tools/clean.php": ("UNKNOWN", ""), "ANY /tools/close.php": ("LIKELY", "")}
WANT["phpfoldernginx"] = {"ANY /notes/drop": ("UNKNOWN", ""), "ANY /tools/clean.php": ("UNKNOWN", ""), "ANY /tools/close.php": ("UNKNOWN", "htaccess-ignored")}
# 밖으로 보내는 요청에 토큰을 붙이는 인터셉터(OkHttp): 이름이 Auth 여도 들어오는 요청의 확인이 아니다
SRC["outgoing"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.4'; implementation 'com.squareup.okhttp3:okhttp:4.12.0' }
=== src/main/java/kr/tide/TideApplication.java
package kr.tide;
@SpringBootApplication
public class TideApplication { public static void main(String[] a) { SpringApplication.run(TideApplication.class, a); } }
=== src/main/java/kr/tide/client/AuthInterceptor.java
package kr.tide.client;
import okhttp3.Interceptor;
import okhttp3.Request;
import okhttp3.Response;
public class AuthInterceptor implements Interceptor {
  private final String key;
  public AuthInterceptor(String key) { this.key = key; }
  @Override
  public Response intercept(Chain chain) throws IOException {
    Request next = chain.request().newBuilder().addHeader("Authorization", key).build();
    return chain.proceed(next);
  }
}
=== src/main/java/kr/tide/client/TideClient.java
package kr.tide.client;
import okhttp3.OkHttpClient;
@Component
public class TideClient {
  private final OkHttpClient http;
  public TideClient(@Value("${tide.key}") String key) {
    this.http = new OkHttpClient.Builder().addInterceptor(new AuthInterceptor(key)).build();
  }
}
=== src/main/java/kr/tide/web/NoteController.java
package kr.tide.web;
@RestController
public class NoteController {
  private final JdbcTemplate jdbc;
  public NoteController(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  @DeleteMapping("/notes/{id}")
  public void drop(@PathVariable long id) { jdbc.update("DELETE FROM notes WHERE id = ?", id); }
}
'''
WANT["outgoing"] = {"DELETE /notes/{id}": ("UNKNOWN", "")}

# Go: 거래를 여는 것(오류가 나면 그만둔다)과 누구인지 알아만 두는 것은 로그인 확인이 아니다. var 로 적기만 한 이름은 빈 값에서 시작한다
SRC["gozero"] = r'''
=== go.mod
module tide
go 1.22
require github.com/labstack/echo/v4 v4.12.0
=== main.go
package main
import (
	"database/sql"
	"github.com/labstack/echo/v4"
)
type server struct {
	db   *sql.DB
	book Crews
}
func main() {
	db, _ := sql.Open("postgres", "")
	s := &server{db: db, book: open(db)}
	e := echo.New()
	e.Use(InTx(db))
	e.Use(Visitor(db))
	e.DELETE("/notes/:id", s.drop)
	e.DELETE("/bills/:id", s.drop, NeedKey(s.book))
	e.DELETE("/crates/:id", s.drop, NeedCrew(s.book))
	e.DELETE("/ropes/:id", s.drop, FromRow(db))
	e.DELETE("/masts/:id", s.drop, FromOrm(orm))
	e.Start(":8080")
}
func (s *server) drop(c echo.Context) error {
	_, err := s.db.Exec("DELETE FROM notes WHERE id = $1", c.Param("id"))
	return err
}
=== middle.go
package main
import (
	"database/sql"
	"net/http"
	"strings"
	"github.com/labstack/echo/v4"
)
type Crew struct {
	ID     int64
	Locked bool
}
type Crews interface {
	Authenticate(r *http.Request) (*Crew, error)
	ByToken(token string) (*Crew, error)
}
func InTx(db *sql.DB) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			tx, err := db.BeginTx(c.Request().Context(), nil)
			if err != nil {
				return err
			}
			c.Set("tx", tx)
			if err := next(c); err != nil {
				tx.Rollback()
				return err
			}
			return tx.Commit()
		}
	}
}
func Visitor(db *sql.DB) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			var crew *Crew
			if cookie, err := c.Cookie("sid"); err == nil {
				crew = load(db, cookie.Value)
			}
			if crew != nil && crew.Locked {
				return c.JSON(http.StatusUnauthorized, "login again")
			}
			c.Set("crew", crew)
			return next(c)
		}
	}
}
func NeedKey(book Crews) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			var token string
			if h := c.Request().Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
				token = strings.TrimPrefix(h, "Bearer ")
			}
			if token == "" {
				return echo.ErrBadRequest
			}
			crew, err := book.ByToken(token)
			if err != nil {
				return err
			}
			c.Set("crew", crew)
			return next(c)
		}
	}
}
func NeedCrew(book Crews) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			crew, err := book.Authenticate(c.Request())
			if err != nil {
				return err
			}
			c.Set("crew", crew)
			return next(c)
		}
	}
}
func FromRow(db *sql.DB) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			var id int64
			token := c.Request().Header.Get("X-Session-Token")
			db.QueryRow("SELECT crew_id FROM sessions WHERE token = $1", token).Scan(&id)
			if id == 0 {
				return echo.ErrBadRequest
			}
			c.Set("crew", id)
			return next(c)
		}
	}
}
func FromOrm(orm *gorm.DB) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			var row Seat
			token := c.Request().Header.Get("X-Session-Token")
			if err := orm.Where("token = ?", token).First(&row).Error; err != nil {
				return echo.ErrBadRequest
			}
			c.Set("crew", row.CrewID)
			return next(c)
		}
	}
}
'''
WANT["gozero"] = {"DELETE /notes/{id}": ("UNKNOWN", "other-address"), "DELETE /bills/{id}": ("REQUIRED", ""), "DELETE /crates/{id}": ("REQUIRED", ""), "DELETE /ropes/{id}": ("REQUIRED", ""),
                  "DELETE /masts/{id}": ("REQUIRED", "")}

# Go: 문맥에서 꺼내는 것이 요청 번호나 거래면 로그인 확인이 아니다. 회원을 꺼내 없으면 그만두는 것은 맞다
SRC["goctx"] = r'''
=== go.mod
module tide
go 1.22
require github.com/go-chi/chi/v5 v5.0.12
=== main.go
package main
import (
	"database/sql"
	"net/http"
	"github.com/go-chi/chi/v5"
	"tide/crew"
	"tide/trace"
)
type server struct {
	db  *sql.DB
	log *trace.Log
}
func main() {
	s := &server{}
	r := chi.NewRouter()
	r.Delete("/notes/{id}", s.dropNote)
	r.Delete("/bills/{id}", s.dropBill)
	r.Delete("/crates/{id}", s.dropCrate)
	r.Delete("/ropes/{id}", s.dropRope)
	r.Delete("/masts/{id}", s.dropMast)
	r.Delete("/sails/{id}", s.dropSail)
	r.Delete("/buoys/{id}", s.dropBuoy)
	http.ListenAndServe(":8080", r)
}
func (s *server) dropNote(w http.ResponseWriter, r *http.Request) {
	log := s.log.
		WithContext(r.Context()).
		Named("drop")
	log.Info("start")
	s.db.Exec("DELETE FROM notes WHERE id = $1", chi.URLParam(r, "id"))
}
func (s *server) dropBill(w http.ResponseWriter, r *http.Request) {
	if c := crew.MemberFromContext(r.Context()); c == nil {
		http.Error(w, "login", http.StatusUnauthorized)
		return
	}
	s.db.Exec("DELETE FROM bills WHERE id = $1", chi.URLParam(r, "id"))
}
func (s *server) dropCrate(w http.ResponseWriter, r *http.Request) {
	m, ok := crew.LookFromContext(r.Context())
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	s.db.Exec("DELETE FROM crates WHERE id = $1 AND who = $2", chi.URLParam(r, "id"), m.ID)
}
func (s *server) dropRope(w http.ResponseWriter, r *http.Request) {
	who := crew.UserIDFromContext(r.Context())
	if who == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.db.Exec("DELETE FROM ropes WHERE id = $1 AND who = $2", chi.URLParam(r, "id"), who)
}
func (s *server) dropMast(w http.ResponseWriter, r *http.Request) {
	m := crew.MemberFromContext(r.Context())
	s.db.Exec("DELETE FROM masts WHERE id = $1 AND who = $2", chi.URLParam(r, "id"), m.ID)
}
func (s *server) dropSail(w http.ResponseWriter, r *http.Request) {
	who := "guest"
	if m, ok := r.Context().Value(memberKey).(*crew.Member); ok {
		who = m.Name
	}
	s.db.Exec("DELETE FROM sails WHERE id = $1 OR who = $2", chi.URLParam(r, "id"), who)
}
func (s *server) dropBuoy(w http.ResponseWriter, r *http.Request) {
	if id, ok := r.Context().Value(traceKey).(string); !ok || id == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.db.Exec("DELETE FROM buoys WHERE id = $1", chi.URLParam(r, "id"))
}
=== trace/trace.go
package trace
import "context"
type key struct{}
type Log struct{ with string }
func FromContext(ctx context.Context) string {
	id, _ := ctx.Value(key{}).(string)
	return id
}
func (l *Log) WithContext(ctx context.Context) *Log {
	if requestID := FromContext(ctx); requestID != "" {
		return &Log{with: requestID}
	}
	return l
}
func (l *Log) Named(name string) *Log { return l }
func (l *Log) Info(text string)       {}
=== crew/crew.go
package crew
import "context"
type key struct{}
type Member struct {
	ID   int64
	Name string
}
func MemberFromContext(ctx context.Context) *Member {
	m, _ := ctx.Value(key{}).(*Member)
	return m
}
func LookFromContext(ctx context.Context) (*Member, bool) {
	m, ok := ctx.Value(key{}).(*Member)
	return m, ok
}
func UserIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(key{}).(string)
	return id
}
'''
# 오류 처리기(인자 넷)와 시험 파일이 만든 앱에 건 확인은 서비스의 주소를 막지 않는다
SRC["jserr"] = r'''
=== package.json
{"name":"tide","dependencies":{"express":"4","jsonwebtoken":"9"}}
=== src/app.js
const express = require('express');
const crew = require('./crew');
const app = express();
app.use((err, req, res, next) => {
  if (!req.headers.authorization) return res.status(401).json({ message: 'login' });
  next(err);
});
app.delete('/decks/:id', (req, res) => { db.query('DELETE FROM decks WHERE id = ?', [req.params.id]); res.end(); });
app.use('/crew', crew);
module.exports = app;
=== src/crew.js
const express = require('express');
const router = express.Router();
router.delete('/:id', (req, res) => { db.query('DELETE FROM crew WHERE id = ?', [req.params.id]); res.end(); });
module.exports = router;
=== src/crew.test.js
const express = require('express');
const app = express();
app.use((req, res, next) => {
  if (!req.headers.authorization) return res.status(401).end();
  next();
});
app.get('/ping', (req, res) => res.end());
'''
WANT["jserr"] = {"DELETE /decks/:id": ("UNKNOWN", ""), "DELETE /crew/:id": ("UNKNOWN", "")}
# 시험할 때만 쓰는 보안 설정: 서비스에는 로그인 장치가 없다
SRC["springtestonly"] = r'''
=== pom.xml
<project><groupId>com.tide</groupId><artifactId>tide</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
=== src/main/java/com/tide/DeckController.java
package com.tide;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/decks")
public class DeckController {
    private final DeckRepository decks;
    @DeleteMapping("/{id}")
    public void drop(@PathVariable Long id) { decks.deleteById(id); }
}
=== src/test/java/com/tide/CheckSecurityConfig.java
package com.tide;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
public class CheckSecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
}
'''
WANT["springtestonly"] = {"DELETE /decks/{id}": ("UNKNOWN", "")}
SRC["flasktestonly"] = r'''
=== requirements.txt
flask==3.0
=== app/main.py
from flask import Flask
app = Flask(__name__)
@app.delete("/decks/<int:id>")
def drop(id):
    db.execute("DELETE FROM decks WHERE id = %s", (id,))
    return ""
=== tests/test_main.py
import os
from flask import abort, request
from app.main import app
@app.before_request
def gate():
    if request.headers.get("Authorization") != os.environ["KEY"]:
        abort(401)
'''
WANT["flasktestonly"] = {"DELETE /decks/<int:id>": ("UNKNOWN", "")}
# @app.post("/…") 의 post 는 주소를 적는 이름이다: 저장소에 토큰을 보는 post 가 따로 있어도 로그인 확인이 아니다
SRC["pyverbs"] = r'''
=== requirements.txt
fastapi==0.110
=== app/main.py
from fastapi import Depends, FastAPI
from .lock import known
app = FastAPI()
@app.post("/decks/{id}/wash")
def wash(id: int):
    db.execute("DELETE FROM dirt WHERE deck = %s", (id,))
@app.delete("/sails/{id}")
def furl(id: int):
    db.execute("DELETE FROM sails WHERE id = %s", (id,))
@app.post("/masts/{id}/drop", dependencies=[Depends(known)])
def drop(id: int):
    db.execute("DELETE FROM masts WHERE id = %s", (id,))
HOLDS = [Depends(known)]
@app.post("/holds/{id}/pump", dependencies=HOLDS)
def pump(id: int):
    db.execute("DELETE FROM holds WHERE id = %s", (id,))
=== app/lock.py
import os
from fastapi import Header, HTTPException
def known(authorization: str = Header(None)):
    if not authorization or authorization != os.environ["KEY"]:
        raise HTTPException(status_code=401, detail="login")
=== app/wire.py
class Wire:
    def post(self, url, token=None):
        if not token:
            raise PermissionError("login first")
        return self.http.send(url, token)
=== tests/test_wire.py
class FakeWire:
    def delete(self, url, headers=None):
        if not (headers or {}).get("Authorization"):
            raise PermissionError("401")
        return {"ok": True}
'''
WANT["pyverbs"] = {"POST /decks/{id}/wash": ("UNKNOWN", ""), "DELETE /sails/{id}": ("UNKNOWN", ""), "POST /masts/{id}/drop": ("REQUIRED", ""), "POST /holds/{id}/pump": ("REQUIRED", "")}
WANT["goctx"] = {"DELETE /notes/{id}": ("UNKNOWN", ""), "DELETE /bills/{id}": ("REQUIRED", ""), "DELETE /crates/{id}": ("REQUIRED", ""), "DELETE /ropes/{id}": ("REQUIRED", ""),
                 "DELETE /masts/{id}": ("LIKELY", ""), "DELETE /sails/{id}": ("UNKNOWN", ""), "DELETE /buoys/{id}": ("UNKNOWN", "")}

# ------------------------------------------------------------------ 요청 방식(GET · POST)에 따라 확인을 건너뛰는 검사
SRC["verbmvc"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.4' }
=== src/main/java/kr/reed/ReedApplication.java
package kr.reed;
@SpringBootApplication
public class ReedApplication { public static void main(String[] a) { SpringApplication.run(ReedApplication.class, a); } }
=== src/main/java/kr/reed/web/MemberCheckInterceptor.java
package kr.reed.web;
import org.springframework.web.servlet.HandlerInterceptor;
public class MemberCheckInterceptor implements HandlerInterceptor {
  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
    if (HttpMethod.GET.matches(request.getMethod()) || "OPTIONS".equals(request.getMethod())) return true;
    if (request.getSession().getAttribute("member") == null) { response.sendError(401); return false; }
    return true;
  }
}
=== src/main/java/kr/reed/web/WebConfig.java
package kr.reed.web;
@Configuration
public class WebConfig implements WebMvcConfigurer {
  @Override
  public void addInterceptors(InterceptorRegistry registry) { registry.addInterceptor(new MemberCheckInterceptor()).addPathPatterns("/reeds/**"); }
}
=== src/main/java/kr/reed/web/ReedController.java
package kr.reed.web;
@RestController
@RequestMapping("/reeds")
public class ReedController {
  private final ReedRepository reeds;
  @GetMapping("/bill") public Object bill(@RequestParam Long id) { return reeds.findBillById(id); }
  @PostMapping("/cut") public Object cut(@RequestParam Long id) { reeds.deleteById(id); return "ok"; }
}
'''
WANT["verbmvc"] = {"GET /reeds/bill": ("UNKNOWN", "never-stops"), "POST /reeds/cut": ("REQUIRED", "")}
SRC["verbjs"] = r'''
=== package.json
{"name": "reed", "dependencies": {"express": "4.19.2"}}
=== guard.js
function requireMember(req, res, next) {
  if (['GET', 'HEAD'].includes(req.method)) return next();
  if (!req.session.uid) return res.status(401).end();
  next();
}
module.exports = { requireMember };
=== app.js
const express = require('express');
const { requireMember } = require('./guard');
const app = express();
app.use(requireMember);
app.get('/bills', async (req, res) => { res.json(await db.collection('bills').find({}).toArray()); });
app.post('/bills', async (req, res) => { await db.collection('bills').insertOne(req.body); res.end(); });
app.listen(3000);
'''
WANT["verbjs"] = {"GET /bills": ("UNKNOWN", "never-stops"), "POST /bills": ("REQUIRED", "")}
SRC["verbjsone"] = r'''
=== package.json
{"name": "reed", "dependencies": {"express": "4.19.2"}}
=== guard.js
exports.requireOwner = (req, res, next) => {
  if (req.method === 'DELETE') return next();
  if (!req.session.uid) return res.status(401).end();
  next();
};
=== app.js
const express = require('express');
const { requireOwner } = require('./guard');
const app = express();
app.delete('/desks/:id', requireOwner, async (req, res) => { await db.collection('desks').deleteOne({ id: req.params.id }); res.end(); });
app.put('/desks/:id', requireOwner, async (req, res) => { await db.collection('desks').updateOne({ id: req.params.id }, req.body); res.end(); });
app.listen(3001);
'''
WANT["verbjsone"] = {"DELETE /desks/:id": ("UNKNOWN", "never-stops"), "PUT /desks/:id": ("REQUIRED", "")}
SRC["verbdrf"] = r'''
=== requirements.txt
Django==5.0
djangorestframework==3.15.0
=== shop/perms.py
from rest_framework import permissions


class StaffWrites(permissions.BasePermission):
    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        elif request.method == "DELETE":
            return True
        return bool(request.user and request.user.is_staff)
=== shop/views.py
from rest_framework.response import Response
from rest_framework.views import APIView
from .models import Bill
from .perms import StaffWrites


class Bills(APIView):
    permission_classes = [StaffWrites]

    def get(self, request, pk):
        return Response(Bill.objects.filter(pk=pk).values())

    def post(self, request, pk):
        Bill.objects.filter(pk=pk).update(paid=True)
        return Response({})

    def delete(self, request, pk):
        Bill.objects.filter(pk=pk).delete()
        return Response({})
=== shop/urls.py
from django.urls import path
from . import views

urlpatterns = [path("bills/<int:pk>/", views.Bills.as_view())]
'''
WANT["verbdrf"] = {"GET /bills/<int:pk>": ("UNKNOWN", "never-stops"), "POST /bills/<int:pk>": ("REQUIRED", ""), "DELETE /bills/<int:pk>": ("UNKNOWN", "never-stops")}
SRC["verbflask"] = r'''
=== requirements.txt
flask==3.0
=== app.py
from flask import Flask, session, request, redirect, jsonify
app = Flask(__name__)


@app.before_request
def need_login():
    if request.method in ("GET", "HEAD"):
        return None
    if not session.get("uid"):
        return redirect("/login")


@app.route("/bills", methods=["GET"])
def bills():
    return jsonify(Bill.query.all())


@app.route("/bills", methods=["POST"])
def add_bill():
    db.session.add(Bill(**request.json))
    return "ok"
'''
WANT["verbflask"] = {"GET /bills": ("UNKNOWN", "never-stops"), "POST /bills": ("REQUIRED", "")}

# ------------------------------------------------------------------ 라이브러리가 만들어 준 검사에 붙인 이름: 이름이 아니라 무엇으로 만들었는지를 본다
SRC["jsborn"] = r'''
=== package.json
{"name": "reed", "dependencies": {"express": "4.19.2", "express-jwt": "8.4.1", "express-rate-limit": "7.1.0", "passport": "0.7.0"}}
=== lib/gates.js
const { expressjwt } = require('express-jwt');
const rateLimit = require('express-rate-limit');
const passport = require('passport');
const KEY = process.env.KEY;
const requireMember = expressjwt({ secret: KEY, algorithms: ['HS256'] });
const checkMember = expressjwt({
  secret: KEY,
  algorithms: ['HS256'],
  credentialsRequired: false,
});
const loginGate = rateLimit({ windowMs: 60000, max: 5, message: 'Too many login attempts' });
const staffOnly = passport.authenticate('jwt', { session: false });
module.exports = { requireMember, checkMember, loginGate, staffOnly };
=== app.js
const express = require('express');
const gates = require('./lib/gates');
const { checkMember, staffOnly } = require('./lib/gates');
const app = express();
app.get('/reed/a', gates.requireMember, async (req, res) => { res.json(await db.collection('bills').find({}).toArray()); });
app.get('/reed/b', checkMember, async (req, res) => { res.json(await db.collection('bills').find({}).toArray()); });
app.get('/reed/c', gates.loginGate, async (req, res) => { res.json(await db.collection('bills').find({}).toArray()); });
app.get('/reed/d', staffOnly, async (req, res) => { res.json(await db.collection('bills').find({}).toArray()); });
app.listen(3000);
'''
WANT["jsborn"] = {"GET /reed/a": ("REQUIRED", ""), "GET /reed/b": ("UNKNOWN", "never-stops"), "GET /reed/c": ("UNKNOWN", ""), "GET /reed/d": ("REQUIRED", "")}
SRC["jsrouter"] = r'''
=== package.json
{"dependencies":{"express":"4.19.0"}}
=== app.js
const express = require('express');
const authRouter = require('./routes/auth');
const reedRouter = require('./routes/reed');
const app = express();
app.use(express.json());
app.use(authRouter);
app.use(reedRouter);
app.listen(3000);
=== routes/auth.js
const express = require('express');
const authRouter = express.Router();
authRouter.post('/login', async (req, res) => { const u = await User.findOne({ where: { name: req.body.name } }); res.json({ token: sign(u) }); });
module.exports = authRouter;
=== routes/reed.js
const express = require('express');
const router = express.Router();
const requireRole = require('../lib/requireRole');
const adminOnly = requireRole('admin');
router.get('/reed/a', async (req, res) => { res.json(await Reed.findAll()); });
router.delete('/reed/b', adminOnly, async (req, res) => { await Reed.destroy({ where: { id: req.query.id } }); res.end(); });
module.exports = router;
=== lib/requireRole.js
module.exports = function requireRole(role) {
  return (req, res, next) => {
    if (!req.session.user || req.session.user.role !== role) return res.status(403).end();
    next();
  };
};
'''
WANT["jsrouter"] = {"GET /reed/a": ("UNKNOWN", ""), "DELETE /reed/b": ("REQUIRED", "")}

SRC["railsservice"] = r'''
=== Gemfile
gem 'rails', '~> 7.0'
=== config/routes.rb
Rails.application.routes.draw do
  resources :reeds, only: [:index, :destroy]
  resources :ferns, only: [:index]
end
=== app/controllers/application_controller.rb
class ApplicationController < ActionController::API
end
=== app/controllers/reeds_controller.rb
class ReedsController < ApplicationController
  before_action :authorize_request
  def index
    render json: Reed.all
  end
  def destroy
    Reed.find(params[:id]).destroy
    head :no_content
  end
  private
  def authorize_request
    @current_user = (AuthorizeApiRequest.new(request.headers).call)[:user]
  end
end
=== app/controllers/ferns_controller.rb
class FernsController < ApplicationController
  before_action :authenticate_member
  def index
    render json: Fern.all
  end
  private
  def authenticate_member
    @current_user = GuestLookup.new(request.headers).call[:user]
  end
end
=== app/auth/authorize_api_request.rb
class AuthorizeApiRequest
  def initialize(headers = {})
    @headers = headers
  end
  def call
    { user: user }
  end
  private
  attr_reader :headers
  def user
    @user ||= User.find(decoded_auth_token[:user_id]) if decoded_auth_token
  rescue ActiveRecord::RecordNotFound => e
    raise(ExceptionHandler::InvalidToken, "no #{e.message}")
  end
  def decoded_auth_token
    @decoded_auth_token ||= JsonWebToken.decode(http_auth_header)
  end
  def http_auth_header
    if headers['Authorization'].present?
      return headers['Authorization'].split(' ').last
    end
    raise(ExceptionHandler::MissingToken, 'missing')
  end
end
=== app/auth/guest_lookup.rb
class GuestLookup
  def initialize(headers = {})
    @headers = headers
  end
  def call
    { user: guest }
  end
  private
  attr_reader :headers
  def guest
    return nil unless headers['Authorization'].present?
    User.find_by(token: headers['Authorization'])
  end
end
=== app/lib/json_web_token.rb
class JsonWebToken
  def self.decode(token)
    body = JWT.decode(token, KEY)[0]
    HashWithIndifferentAccess.new body
  rescue JWT::DecodeError => e
    raise ExceptionHandler::InvalidToken, e.message
  end
end
'''
WANT["railsservice"] = {"GET /reeds": ("REQUIRED", ""), "DELETE /reeds/{id}": ("REQUIRED", ""), "GET /ferns": ("UNKNOWN", "never-stops")}

SRC["pyborn"] = r'''
=== requirements.txt
fastapi==0.110
=== who.py
from fastapi.security import HTTPBearer, OAuth2PasswordBearer

need_token = HTTPBearer()
check_token = OAuth2PasswordBearer(tokenUrl="login", auto_error=False)
=== main.py
from fastapi import Depends, FastAPI
from who import check_token, need_token

app = FastAPI()


@app.get("/reed/a")
def bills(token=Depends(need_token)):
    return db.query(Bill).all()


@app.get("/reed/b")
def notes(token: str = Depends(check_token)):
    return db.query(Note).all()
'''
WANT["pyborn"] = {"GET /reed/a": ("UNKNOWN", "never-stops"), "GET /reed/b": ("UNKNOWN", "never-stops")}          # HTTPBearer 는 토큰을 꺼내 줄 뿐 맞는지는 보지 않는다

SRC["pytoken"] = r'''
=== requirements.txt
fastapi==0.110
=== main.py
import jwt
from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import OAuth2PasswordBearer
from corp_sso import client

app = FastAPI()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


@app.get("/reed/a")
def bills(token: str = Depends(oauth2_scheme)):
    said = jwt.decode(token, KEY, algorithms=["HS256"])
    return db.query(Bill).filter(Bill.owner == said["sub"]).all()


@app.get("/reed/b")
def notes(token: str = Depends(oauth2_scheme)):
    return db.query(Note).all()


@app.get("/reed/c")
def memos(token: str = Depends(oauth2_scheme)):
    me = client.person_of(token)
    return db.query(Memo).filter(Memo.owner == me).all()


@app.get("/reed/d", dependencies=[Depends(oauth2_scheme)])
def boxes():
    return db.query(Box).all()


@app.get("/reed/e")
def crates(token: str = Depends(oauth2_scheme)):
    try:
        said = jwt.decode(token, KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
    return db.query(Crate).filter(Crate.owner == said["sub"]).all()
'''
WANT["pytoken"] = {"GET /reed/a": ("REQUIRED", ""), "GET /reed/b": ("UNKNOWN", "never-stops"), "GET /reed/c": ("LIKELY", ""), "GET /reed/d": ("UNKNOWN", "never-stops"), "GET /reed/e": ("REQUIRED", "")}

# ------------------------------------------------------------------ PHP: 모든 기능보다 먼저 도는 before() 가 묻기만 하는가, 돌려보내는가
SRC["phpbefore"] = r'''
=== composer.json
{"require": {"phpixie/core": "2.*"}}
=== classes/App/Page.php
<?php
namespace App;
class Page extends \PHPixie\Controller {
    public function before() {
        $this->view = $this->pixie->view('main');
        if ($this->mustCheckReferer()) { $this->checkReferer(); }
    }
    protected function mustCheckReferer() { return $this->pixie->config->get('page.referer'); }
    protected function checkReferer() { $this->from = $this->request->server('HTTP_REFERER'); }
}
=== classes/App/Controller/Ledger.php
<?php
namespace App\Controller;
use App\Page;
class Ledger extends Page {
    public function before() {
        if (is_null($this->pixie->auth->user())) {
            $this->redirect('/user/login?next=' . rawurlencode($this->request->server('REQUEST_URI')));
        }
        parent::before();
        if (!$this->execute) { return; }
        $this->view->title = 'Ledger';
    }
    public function action_close() { $this->pixie->db->query('delete')->table('ledger')->where('id', $this->request->post('id'))->execute(); }
}
=== classes/App/Controller/Gallery.php
<?php
namespace App\Controller;
use App\Page;
class Gallery extends Page {
    public function before() {
        parent::before();
        $user = $this->pixie->auth->user();
        if ($user) { $this->view->name = $user->name; }
    }
    public function action_drop() { $this->pixie->db->query('delete')->table('gallery')->where('id', $this->request->post('id'))->execute(); }
}
=== classes/App/Controller/Vault.php
<?php
namespace App\Controller;
use App\Page;
class Vault extends Page {
    public function __construct($pixie) {
        parent::__construct($pixie);
        if (!isset($_SESSION['staff_id'])) { throw new \App\Exception\Denied(); }
    }
    public function action_open() { $this->pixie->db->query('delete')->table('vault')->where('id', $this->request->post('id'))->execute(); }
}
'''
WANT["phpbefore"] = {"ANY /ledger/close": ("REQUIRED", ""), "ANY /gallery/drop": ("UNKNOWN", ""), "ANY /vault/open": ("REQUIRED", "")}

# ------------------------------------------------------------------ 이름은 보안 같지만 로그인과 상관없는 것
SRC["headeronly"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.4'
  implementation 'org.springframework.boot:spring-boot-starter-data-jpa:3.2.4' }
=== src/main/java/kr/gift/GiftApplication.java
package kr.gift;
@SpringBootApplication
public class GiftApplication { public static void main(String[] a) { SpringApplication.run(GiftApplication.class, a); } }
=== src/main/java/kr/gift/HttpHeaderSecurityFilter.java
package kr.gift;
import org.springframework.web.filter.OncePerRequestFilter;
@Component
public class HttpHeaderSecurityFilter extends OncePerRequestFilter {
  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    chain.doFilter(req, res);
  }
}
=== src/main/java/kr/gift/UnlockCodeFilter.java
package kr.gift;
import org.springframework.web.filter.OncePerRequestFilter;
@Component
public class UnlockCodeFilter extends OncePerRequestFilter {
  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
    String code = req.getParameter("unlock");
    if (code != null) { req.setAttribute("unlock", code); }
    chain.doFilter(req, res);
  }
}
=== src/main/java/kr/gift/GiftController.java
package kr.gift;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/gifts")
public class GiftController {
  private final GiftRepository gifts;
  public GiftController(GiftRepository gifts) { this.gifts = gifts; }
  @GetMapping("/all")
  public List<Gift> all() { return gifts.findAll(); }
  @DeleteMapping("/{id}")
  public void drop(@PathVariable Long id) { gifts.deleteById(id); }
}
=== src/main/java/kr/gift/GiftRepository.java
package kr.gift;
import org.springframework.data.jpa.repository.JpaRepository;
public interface GiftRepository extends JpaRepository<Gift, Long> {}
'''
WANT["headeronly"] = {"GET /gifts/all": ("UNKNOWN", ""), "DELETE /gifts/{id}": ("UNKNOWN", "")}
SRC["throttle"] = r'''
=== package.json
{"name": "seat", "dependencies": {"@nestjs/core": "10.3.0", "@nestjs/common": "10.3.0", "@nestjs/throttler": "5.1.0"}}
=== src/main.ts
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
NestFactory.create(AppModule).then((app) => app.listen(3000));
=== src/app.module.ts
import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { TicketController } from './ticket.controller';
import { TicketService } from './ticket.service';
@Module({
  imports: [ThrottlerModule.forRoot([{ ttl: 60000, limit: 20 }])],
  controllers: [TicketController],
  providers: [TicketService, { provide: APP_GUARD, useClass: ThrottlerGuard }],
})
export class AppModule {}
=== src/ticket.controller.ts
import { Controller, Delete, Param } from '@nestjs/common';
import { TicketService } from './ticket.service';
@Controller('tickets')
export class TicketController {
  constructor(private readonly tickets: TicketService) {}
  @Delete(':id')
  drop(@Param('id') id: string) { return this.tickets.drop(id); }
}
=== src/ticket.service.ts
import { Injectable } from '@nestjs/common';
@Injectable()
export class TicketService {
  constructor(private readonly repo: TicketRepository) {}
  drop(id: string) { return this.repo.delete(id); }
}
'''
WANT["throttle"] = {"DELETE /tickets/:id": ("UNKNOWN", "")}

# ------------------------------------------------------------------ Azure Functions: 안 적으면 방식마다 기본값이 다르다
SRC["azurejs"] = r'''
=== package.json
{"name": "orders-fn", "main": "src/functions/*.js", "dependencies": {"@azure/functions": "^4.5.0"}}
=== host.json
{"version": "2.0", "extensions": {"http": {"routePrefix": "svc"}}}
=== src/lib/guard.js
const { verify } = require('jsonwebtoken');
exports.withLogin = (handler) => async (request, context) => {
  try { context.member = verify(request.headers.get('authorization'), process.env.KEY); } catch (e) { return { status: 401 }; }
  return handler(request, context);
};
=== src/lib/cancel.js
const db = require('./db');
exports.cancel = async (request) => {
  await db.query('UPDATE orders SET canceled = 1 WHERE id = @id', { id: (await request.json()).id });
  return { status: 204 };
};
=== src/functions/orders.js
const { app } = require('@azure/functions');
const db = require('../lib/db');
const { withLogin } = require('../lib/guard');
const { cancel } = require('../lib/cancel');

app.http('getOrder', {
  methods: ['GET'],
  route: 'orders/{id}',
  handler: async (request, context) => ({ jsonBody: await db.query('SELECT * FROM orders WHERE id = @id', { id: request.params.id }) })
});

async function refund(request, context) {
  await db.query('UPDATE orders SET refunded = 1 WHERE id = @id', { id: (await request.json()).id });
  return { status: 204 };
}
app.http('refund', { methods: ['POST'], authLevel: 'function', handler: refund });

async function mine(request, context) {
  return { jsonBody: await db.query('SELECT * FROM orders WHERE owner = @o', { o: context.member.id }) };
}
app.http('mine', { methods: ['GET'], handler: withLogin(mine) });
app.post('cancel', { authLevel: 'anonymous', handler: cancel });
'''
WANT["azurejs"] = {"GET /svc/orders/{id}": ("PUBLIC", ""), "POST /svc/refund": ("REQUIRED", ""), "GET /svc/mine": ("REQUIRED", ""), "POST /svc/cancel": ("PUBLIC", "")}
SRC["azurepy"] = r'''
=== requirements.txt
azure-functions==1.18
=== function_app.py
import azure.functions as func
import db

app = func.FunctionApp()


@app.route(route="orders/{id}", methods=["GET"], auth_level=func.AuthLevel.ANONYMOUS)
def get_order(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse(str(db.fetch("SELECT * FROM orders WHERE id = %s", (req.route_params.get("id"),))))


@app.route(route="refund", methods=["POST"])
def refund(req: func.HttpRequest) -> func.HttpResponse:
    db.execute("UPDATE orders SET refunded = 1 WHERE id = %s", (req.get_json()["id"],))
    return func.HttpResponse(status_code=204)
'''
WANT["azurepy"] = {"GET /api/orders/{id}": ("PUBLIC", ""), "POST /api/refund": ("REQUIRED", "")}
SRC["azurejava"] = r'''
=== pom.xml
<project><dependencies><dependency><groupId>com.microsoft.azure.functions</groupId><artifactId>azure-functions-java-library</artifactId><version>3.1.0</version></dependency></dependencies></project>
=== src/main/java/a/Orders.java
package a;

import com.microsoft.azure.functions.*;
import com.microsoft.azure.functions.annotation.*;

public class Orders {
    private final OrderDao dao = new OrderDao();

    @FunctionName("getOrder")
    public HttpResponseMessage get(
            @HttpTrigger(name = "req", methods = {HttpMethod.GET}, authLevel = AuthorizationLevel.ANONYMOUS, route = "orders/{id}") HttpRequestMessage<Optional<String>> request,
            @BindingName("id") String id) {
        return request.createResponseBuilder(HttpStatus.OK).body(dao.findById(id)).build();
    }

    @FunctionName("refund")
    public HttpResponseMessage refund(
            @HttpTrigger(name = "req", methods = {HttpMethod.POST}, route = "refund") HttpRequestMessage<Optional<String>> request) {
        dao.updateRefunded(request.getBody().get());
        return request.createResponseBuilder(HttpStatus.NO_CONTENT).build();
    }
}
'''
WANT["azurejava"] = {"GET /api/orders/{id}": ("PUBLIC", ""), "POST /api/refund": ("REQUIRED", "")}
SRC["azurecs"] = r'''
=== Orders.csproj
<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Microsoft.Azure.Functions.Worker" Version="1.21.0" /></ItemGroup></Project>
=== Orders.cs
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

public class Orders
{
    private readonly OrderDb _db;
    public Orders(OrderDb db) { _db = db; }

    [Function("GetOrder")]
    public HttpResponseData Get([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "orders/{id}")] HttpRequestData req, string id)
    {
        var o = _db.Orders.Find(id);
        return req.CreateResponse(HttpStatusCode.OK);
    }

    [Function("Refund")]
    public HttpResponseData Refund([HttpTrigger(AuthorizationLevel.Function, "post")] HttpRequestData req)
    {
        _db.Orders.Refund(req.ReadAsString());
        _db.SaveChanges();
        return req.CreateResponse(HttpStatusCode.NoContent);
    }
}
'''
WANT["azurecs"] = {"GET /api/orders/{id}": ("PUBLIC", ""), "POST /api/Refund": ("REQUIRED", "")}

# ------------------------------------------------------------------ 만들어 놓고 연결하지 않은 것
_MARK = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.4'
  implementation 'org.springframework.boot:spring-boot-starter-data-jpa:3.2.4' }
=== src/main/java/kr/crew/CrewApplication.java
package kr.crew;
@SpringBootApplication
public class CrewApplication { public static void main(String[] a) { SpringApplication.run(CrewApplication.class, a); } }
=== src/main/java/kr/crew/web/LoginRequired.java
package kr.crew.web;
import java.lang.annotation.*;
@Target(ElementType.METHOD)
%s
public @interface LoginRequired {}
=== src/main/java/kr/crew/web/CrewController.java
package kr.crew.web;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/crews")
public class CrewController {
  private final CrewRepository crews;
  public CrewController(CrewRepository crews) { this.crews = crews; }
  /** {@link LoginRequired} 를 붙인 기능은 로그인한 사람만 쓴다 */
  @LoginRequired
  @DeleteMapping("/{id}")
  public void drop(@PathVariable Long id) { crews.deleteById(id); }
  @PostMapping
  public void add(@RequestBody Crew crew) { crews.save(crew); }
}
=== src/main/java/kr/crew/web/CrewRepository.java
package kr.crew.web;
import org.springframework.data.jpa.repository.JpaRepository;
public interface CrewRepository extends JpaRepository<Crew, Long> {}
=== src/test/java/kr/crew/web/LoginRequiredTest.java
package kr.crew.web;
class LoginRequiredTest { void present() throws Exception { CrewController.class.getMethod("drop", Long.class).isAnnotationPresent(LoginRequired.class); } }
'''
_READER = r'''
=== src/main/java/kr/crew/web/LoginInterceptor.java
package kr.crew.web;
import org.springframework.web.servlet.HandlerInterceptor;
@Component
public class LoginInterceptor implements HandlerInterceptor {
  private static final Logger log = LoggerFactory.getLogger(LoginInterceptor.class);
  public LoginInterceptor() {}
  @Override
  public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws Exception {
    if (((HandlerMethod) handler).getMethodAnnotation(LoginRequired.class) == null) return true;
    if (req.getSession().getAttribute("crew") == null) { res.sendError(401); return false; }
    return true;
  }
}
'''
_PLACED = r'''
=== src/main/java/kr/crew/web/WebConfig.java
package kr.crew.web;
import org.springframework.web.servlet.config.annotation.*;
@Configuration
public class WebConfig implements WebMvcConfigurer {
  @Autowired LoginInterceptor login;
  @Override
  public void addInterceptors(InterceptorRegistry registry) { registry.addInterceptor(login); }
}
'''
_RUN = "@Retention(RetentionPolicy.RUNTIME)"
SRC["markunread"], SRC["markread"], SRC["markhidden"] = _MARK % _RUN, _MARK % _RUN + _READER + _PLACED, _MARK % "@Documented" + _READER + _PLACED
WANT["markunread"] = {"DELETE /crews/{id}": ("UNKNOWN", "mark-unread"), "POST /crews": ("UNKNOWN", "")}
WANT["markread"] = {"DELETE /crews/{id}": ("REQUIRED", ""), "POST /crews": ("UNKNOWN", "")}          # 인터셉터는 표시가 붙은 기능만 확인한다
WANT["markhidden"] = {"DELETE /crews/{id}": ("UNKNOWN", "mark-unread"), "POST /crews": ("UNKNOWN", "")}
SRC["interlost"] = (_MARK % _RUN + _READER).replace("  @LoginRequired\n", "")
WANT["interlost"] = {"DELETE /crews/{id}": ("UNKNOWN", "not-registered"), "POST /crews": ("UNKNOWN", "not-registered")}
# 표시를 읽는 방법은 여러 가지다: 메서드만 · 클래스까지 · 도우미에 맡겨서 · 빼 달라는 표시. 인터셉터가 걸린 주소 밖에 붙인 표시는 아무 일도 하지 않는다
_WAYS = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.4'
  implementation 'org.springframework.boot:spring-boot-starter-jdbc:3.2.4' }
=== src/main/java/kr/farm/FarmApplication.java
package kr.farm;
@SpringBootApplication
public class FarmApplication { public static void main(String[] a) { SpringApplication.run(FarmApplication.class, a); } }
=== src/main/java/kr/farm/web/Auth.java
package kr.farm.web;
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface Auth { Role role() default Role.USER; }
=== src/main/java/kr/farm/web/Role.java
package kr.farm.web;
public enum Role { USER, ADMIN }
=== src/main/java/kr/farm/web/AuthInterceptor.java
package kr.farm.web;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
@Component
@RequiredArgsConstructor
public class AuthInterceptor implements HandlerInterceptor {
  private final TokenService tokens;
  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
%s
    String token = request.getHeader("X-Farm-Token");
    if (token == null || !tokens.verify(token)) {
      response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
      return false;
    }
    return true;
  }
%s
}
=== src/main/java/kr/farm/web/TokenService.java
package kr.farm.web;
@Service
public class TokenService {
  private final JdbcTemplate jdbc;
  TokenService(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  public boolean verify(String token) { return jdbc.queryForObject("SELECT count(*) FROM tokens WHERE value = ?", Integer.class, token) > 0; }
}
=== src/main/java/kr/farm/web/WebConfig.java
package kr.farm.web;
@Configuration
@RequiredArgsConstructor
public class WebConfig implements WebMvcConfigurer {
  private final AuthInterceptor authInterceptor;
  @Override
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(authInterceptor).addPathPatterns("/api/**").excludePathPatterns("/api/open/**");
  }
}
=== src/main/java/kr/farm/web/BarnController.java
package kr.farm.web;
@RestController
@RequiredArgsConstructor
public class BarnController {
  private final JdbcTemplate jdbc;
  @Auth
  @DeleteMapping("/api/barns/{id}")
  public void drop(@PathVariable long id) { jdbc.update("DELETE FROM barn WHERE id = ?", id); }
  @PostMapping("/api/barns")
  public void add(@RequestParam String name) { jdbc.update("INSERT INTO barn(name) VALUES (?)", name); }
  @Auth(role = Role.ADMIN)
  @DeleteMapping("/desk/barns/{id}")
  public void deskDrop(@PathVariable long id) { jdbc.update("DELETE FROM barn WHERE id = ?", id); }
  @Auth
  @PostMapping("/api/open/barns")
  public void openAdd(@RequestParam String name) { jdbc.update("INSERT INTO barn(name) VALUES (?)", name); }
}
=== src/main/java/kr/farm/web/SeedController.java
package kr.farm.web;
@Auth
@RestController
@RequiredArgsConstructor
@RequestMapping("/api/seeds")
public class SeedController {
  private final JdbcTemplate jdbc;
  @DeleteMapping("/{id}")
  public void drop(@PathVariable long id) { jdbc.update("DELETE FROM seed WHERE id = ?", id); }
}
'''
SRC["markmethod"] = _WAYS % ('''    if (!(handler instanceof HandlerMethod)) {
      return true;
    }
    HandlerMethod hm = (HandlerMethod) handler;
    Auth auth = hm.getMethodAnnotation(Auth.class);
    if (auth == null) {
      return true;
    }''', "")
SRC["markboth"] = _WAYS % ('''    if (!(handler instanceof HandlerMethod hm)) return true;
    Auth auth = hm.getMethodAnnotation(Auth.class);
    if (auth == null) auth = hm.getMethod().getDeclaringClass().getAnnotation(Auth.class);
    if (auth == null) return true;''', "")
SRC["markhelper"] = _WAYS % ("    if (!needsLogin(handler)) return true;", '''  private boolean needsLogin(Object handler) {
    if (handler instanceof ResourceHttpRequestHandler) return false;
    Method method = ((HandlerMethod) handler).getMethod();
    return AnnotationUtils.findAnnotation(method, Auth.class) != null || AnnotatedElementUtils.hasAnnotation(((HandlerMethod) handler).getBeanType(), Auth.class);
  }''')
_OUTSIDE = {"DELETE /desk/barns/{id}": ("UNKNOWN", "mark-unread"), "POST /api/open/barns": ("PUBLIC", "mark-unread"), "POST /api/barns": ("UNKNOWN", ""), "DELETE /api/barns/{id}": ("REQUIRED", "")}
WANT["markmethod"] = {**_OUTSIDE, "DELETE /api/seeds/{id}": ("UNKNOWN", "mark-on-class")}
WANT["markboth"] = WANT["markhelper"] = {**_OUTSIDE, "DELETE /api/seeds/{id}": ("REQUIRED", "")}
SRC["marknot"] = _WAYS.replace("@Auth(role = Role.ADMIN)", "@NoAuth").replace("@Auth\n", "@NoAuth\n").replace("@interface Auth {", "@interface NoAuth {").replace("web/Auth.java", "web/NoAuth.java") % (
    '''    if (handler instanceof HandlerMethod && ((HandlerMethod) handler).getMethod().isAnnotationPresent(NoAuth.class)) return true;''', "")
WANT["marknot"] = {"DELETE /api/barns/{id}": ("PUBLIC", ""), "POST /api/barns": ("REQUIRED", ""), "DELETE /desk/barns/{id}": ("PUBLIC", ""), "POST /api/open/barns": ("PUBLIC", ""), "DELETE /api/seeds/{id}": ("REQUIRED", "")}
SRC["markkt"] = r'''
=== build.gradle.kts
dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.2.4") }
=== src/main/kotlin/kr/pond/PondApplication.kt
package kr.pond
@SpringBootApplication
class PondApplication
fun main(args: Array<String>) { runApplication<PondApplication>(*args) }
=== src/main/kotlin/kr/pond/Member.kt
package kr.pond
@Target(AnnotationTarget.FUNCTION)
annotation class MemberOnly
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
annotation class OpenToAll
=== src/main/kotlin/kr/pond/MemberInterceptor.kt
package kr.pond
@Component
class MemberInterceptor(private val sessions: SessionStore) : HandlerInterceptor {
  override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {
    if (handler !is HandlerMethod) return true
    handler.getMethodAnnotation(MemberOnly::class.java) ?: return true
    val session = request.getSession(false)
    if (session?.getAttribute("memberId") == null) {
      response.sendError(401)
      return false
    }
    return true
  }
}
=== src/main/kotlin/kr/pond/StaffInterceptor.kt
package kr.pond
@Component
class StaffInterceptor : HandlerInterceptor {
  override fun preHandle(request: HttpServletRequest, response: HttpServletResponse, handler: Any): Boolean {
    if (handler is HandlerMethod && (handler.hasMethodAnnotation(OpenToAll::class.java) || handler.beanType.isAnnotationPresent(OpenToAll::class.java))) return true
    if (request.getSession(false)?.getAttribute("staffId") == null) throw ResponseStatusException(HttpStatus.UNAUTHORIZED)
    return true
  }
}
=== src/main/kotlin/kr/pond/WebConfig.kt
package kr.pond
@Configuration
class WebConfig(private val memberInterceptor: MemberInterceptor, private val staffInterceptor: StaffInterceptor) : WebMvcConfigurer {
  override fun addInterceptors(registry: InterceptorRegistry) {
    registry.addInterceptor(memberInterceptor).addPathPatterns("/fish/**")
    registry.addInterceptor(staffInterceptor).addPathPatterns("/staff/**")
  }
}
=== src/main/kotlin/kr/pond/FishController.kt
package kr.pond
@RestController
class FishController(private val jdbc: JdbcTemplate) {
  @MemberOnly
  @DeleteMapping("/fish/{id}")
  fun drop(@PathVariable id: Long) { jdbc.update("DELETE FROM fish WHERE id = ?", id) }
  @PostMapping("/fish")
  fun add(@RequestParam name: String) { jdbc.update("INSERT INTO fish(name) VALUES (?)", name) }
  @DeleteMapping("/staff/fish/{id}")
  fun staffDrop(@PathVariable id: Long) { jdbc.update("DELETE FROM fish WHERE id = ?", id) }
  @OpenToAll
  @PostMapping("/staff/fish")
  fun staffAdd(@RequestParam name: String) { jdbc.update("INSERT INTO fish(name) VALUES (?)", name) }
}
'''
WANT["markkt"] = {"DELETE /fish/{id}": ("REQUIRED", ""), "POST /fish": ("UNKNOWN", ""), "DELETE /staff/fish/{id}": ("REQUIRED", ""), "POST /staff/fish": ("PUBLIC", "")}
SRC["markcs"] = r'''
=== Api.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
=== LoginRequiredAttribute.cs
namespace Api;
[AttributeUsage(AttributeTargets.Method)]
public class LoginRequiredAttribute : Attribute
{
    public LoginRequiredAttribute() { }
}
=== CrewController.cs
using Microsoft.AspNetCore.Mvc;
namespace Api;
[ApiController]
[Route("crews")]
public class CrewController : ControllerBase
{
    private readonly CrewDb _db;
    public CrewController(CrewDb db) { _db = db; }
    [LoginRequired]
    [HttpDelete("{id}")]
    public IActionResult Drop(int id) { _db.Crews.Remove(_db.Crews.Find(id)); _db.SaveChanges(); return NoContent(); }
}
'''
WANT["markcs"] = {"DELETE /crews/{id}": ("UNKNOWN", "mark-unread")}
# 로그인한 사람을 넣어 주는 파라미터(@LoginUser): 없으면 예외를 던지는 것만 문이다. 등록하지 않으면 스프링이 요청 값으로 채운다
_ARG = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.4'
  implementation 'org.springframework.boot:spring-boot-starter-jdbc:3.2.4' }
=== src/main/java/kr/dock/DockApplication.java
package kr.dock;
@SpringBootApplication
public class DockApplication { public static void main(String[] a) { SpringApplication.run(DockApplication.class, a); } }
=== src/main/java/kr/dock/web/LoginUser.java
package kr.dock.web;
@Target(ElementType.PARAMETER)
@Retention(RetentionPolicy.RUNTIME)
public @interface LoginUser {}
=== src/main/java/kr/dock/web/SessionUser.java
package kr.dock.web;
public record SessionUser(Long id, String name) {}
=== src/main/java/kr/dock/web/LoginUserArgumentResolver.java
package kr.dock.web;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
@Component
public class LoginUserArgumentResolver implements HandlerMethodArgumentResolver {
  @Override
  public boolean supportsParameter(MethodParameter parameter) {
    return parameter.hasParameterAnnotation(LoginUser.class) && parameter.getParameterType().equals(SessionUser.class);
  }
  @Override
  public Object resolveArgument(MethodParameter parameter, ModelAndViewContainer mav, NativeWebRequest webRequest, WebDataBinderFactory factory) {
%s
  }
}
=== src/main/java/kr/dock/web/BoatController.java
package kr.dock.web;
@RestController
@RequiredArgsConstructor
public class BoatController {
  private final JdbcTemplate jdbc;
  @DeleteMapping("/boats/{id}")
  public void drop(@PathVariable long id, @LoginUser SessionUser user) { jdbc.update("DELETE FROM boat WHERE id = ?", id); }
  @DeleteMapping("/piers/{id}")
  public void dropPier(@PathVariable long id, @LoginUser SessionUser user) {
    if (user == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    jdbc.update("DELETE FROM pier WHERE id = ?", id);
  }
  @DeleteMapping("/ropes/{id}")
  public void dropRope(@PathVariable long id) { jdbc.update("DELETE FROM rope WHERE id = ?", id); }
}
'''
_ARGON = r'''
=== src/main/java/kr/dock/web/WebConfig.java
package kr.dock.web;
@Configuration
@RequiredArgsConstructor
public class WebConfig implements WebMvcConfigurer {
  private final LoginUserArgumentResolver loginUser;
  @Override
  public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) { resolvers.add(loginUser); }
}
'''
_THROW = '''    HttpSession session = webRequest.getNativeRequest(HttpServletRequest.class).getSession(false);
    if (session == null || session.getAttribute("user") == null) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    return session.getAttribute("user");'''
_NULL = '''    HttpServletRequest request = (HttpServletRequest) webRequest.getNativeRequest();
    HttpSession session = request.getSession(false);
    if (session == null) return null;
    return session.getAttribute("user");'''
SRC["argthrow"], SRC["argnull"], SRC["arglost"] = _ARG % _THROW + _ARGON, _ARG % _NULL + _ARGON, _ARG % _THROW
WANT["argthrow"] = {"DELETE /boats/{id}": ("REQUIRED", ""), "DELETE /piers/{id}": ("REQUIRED", ""), "DELETE /ropes/{id}": ("UNKNOWN", "")}
WANT["argnull"] = {"DELETE /boats/{id}": ("UNKNOWN", "never-stops"), "DELETE /piers/{id}": ("REQUIRED", ""), "DELETE /ropes/{id}": ("UNKNOWN", "")}
WANT["arglost"] = {"DELETE /boats/{id}": ("UNKNOWN", "not-registered"), "DELETE /piers/{id}": ("UNKNOWN", "not-registered"), "DELETE /ropes/{id}": ("UNKNOWN", "")}
SRC["marklone"] = _MARK % _RUN + _READER
WANT["marklone"] = {"DELETE /crews/{id}": ("UNKNOWN", "not-registered"), "POST /crews": ("UNKNOWN", "not-registered")}
# 인터셉터 대신 AOP 가 읽는다: @annotation 은 메서드에 붙은 것만, @within 은 클래스에 붙은 것을 본다
_ASPECT = r'''
=== src/main/java/kr/farm/web/AuthAspect.java
package kr.farm.web;
import org.aspectj.lang.annotation.Aspect;
@Aspect
@Component
@RequiredArgsConstructor
public class AuthAspect {
  private final TokenService tokens;
  private final HttpServletRequest request;
  @Around("%s")
  public Object check(ProceedingJoinPoint pjp%s) throws Throwable {
    String token = request.getHeader("X-Farm-Token");
    if (token == null || !tokens.verify(token)) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    return pjp.proceed();
  }
}
'''
_FARM = "\n=== ".join(x for x in (_WAYS % ("", "")).split("\n=== ") if not x.split("\n")[0].endswith(("AuthInterceptor.java", "WebConfig.java")))
SRC["markaop"] = _FARM + _ASPECT % ("@annotation(auth)", ", Auth auth")
SRC["markaopcls"] = _FARM + _ASPECT % ("@annotation(kr.farm.web.Auth) || @within(kr.farm.web.Auth)", "")
WANT["markaop"] = {"DELETE /api/barns/{id}": ("REQUIRED", ""), "POST /api/barns": ("UNKNOWN", ""), "DELETE /desk/barns/{id}": ("REQUIRED", ""), "POST /api/open/barns": ("REQUIRED", ""), "DELETE /api/seeds/{id}": ("UNKNOWN", "mark-on-class")}
WANT["markaopcls"] = {**WANT["markaop"], "DELETE /api/seeds/{id}": ("REQUIRED", "")}
SRC["markrest"] = r'''
=== pom.xml
<project><dependencies><dependency><groupId>org.glassfish.jersey.containers</groupId><artifactId>jersey-container-servlet</artifactId></dependency></dependencies></project>
=== src/main/java/kr/mine/api/Secured.java
package kr.mine.api;
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface TokenNeeded {}
=== src/main/java/kr/mine/api/TokenFilter.java
package kr.mine.api;
import jakarta.ws.rs.container.*;
import jakarta.ws.rs.ext.Provider;
@Provider
public class TokenFilter implements ContainerRequestFilter {
  @Context private ResourceInfo resourceInfo;
  @Inject private TokenStore store;
  @Override
  public void filter(ContainerRequestContext ctx) {
    if (!resourceInfo.getResourceMethod().isAnnotationPresent(TokenNeeded.class)) return;
    String token = ctx.getHeaderString("Authorization");
    if (token == null || !store.verify(token)) ctx.abortWith(Response.status(Response.Status.UNAUTHORIZED).build());
  }
}
=== src/main/java/kr/mine/api/TokenStore.java
package kr.mine.api;
public class TokenStore { @Inject EntityManager em; public boolean verify(String t) { return em.find(Token.class, t) != null; } }
=== src/main/java/kr/mine/api/OreResource.java
package kr.mine.api;
import jakarta.ws.rs.*;
@Path("/ores")
public class OreResource {
  @Inject EntityManager em;
  @DELETE @Path("/{id}") @TokenNeeded
  public void drop(@PathParam("id") long id) { em.remove(em.find(Ore.class, id)); }
  @POST
  public void add(Ore ore) { em.persist(ore); }
}
=== src/main/java/kr/mine/api/CartResource.java
package kr.mine.api;
import jakarta.ws.rs.*;
@Path("/carts")
@TokenNeeded
public class CartResource {
  @Inject EntityManager em;
  @DELETE @Path("/{id}")
  public void drop(@PathParam("id") long id) { em.remove(em.find(Cart.class, id)); }
}
'''
WANT["markrest"] = {"DELETE /ores/{id}": ("REQUIRED", ""), "POST /ores": ("UNKNOWN", ""), "DELETE /carts/{id}": ("UNKNOWN", "mark-on-class")}
SRC["markmw"] = r'''
=== Api.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
=== Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddDbContext<CrewDb>();
var app = builder.Build();
app.UseRouting();
app.UseMiddleware<TokenMiddleware>();
app.MapControllers();
app.Run();
=== LoginRequiredAttribute.cs
namespace Api;
[AttributeUsage(AttributeTargets.Method | AttributeTargets.Class)]
public class LoginRequiredAttribute : Attribute { }
=== TokenMiddleware.cs
namespace Api;
public class TokenMiddleware
{
    private readonly RequestDelegate _next;
    public TokenMiddleware(RequestDelegate next) { _next = next; }
    public async Task InvokeAsync(HttpContext context, CrewDb db)
    {
        var need = context.GetEndpoint()?.Metadata.GetMetadata<LoginRequiredAttribute>();
        if (need == null) { await _next(context); return; }
        string token = context.Request.Headers["X-Token"];
        if (string.IsNullOrEmpty(token) || !await db.Tokens.AnyAsync(t => t.Value == token))
        {
            context.Response.StatusCode = 401;
            return;
        }
        await _next(context);
    }
}
=== CrewController.cs
using Microsoft.AspNetCore.Mvc;
namespace Api;
[ApiController]
[Route("crews")]
public class CrewController : ControllerBase
{
    private readonly CrewDb _db;
    public CrewController(CrewDb db) { _db = db; }
    [LoginRequired]
    [HttpDelete("{id}")]
    public IActionResult Drop(int id) { _db.Crews.Remove(_db.Crews.Find(id)); _db.SaveChanges(); return NoContent(); }
    [HttpPost]
    public IActionResult Add(Crew crew) { _db.Crews.Add(crew); _db.SaveChanges(); return NoContent(); }
}
=== ShipController.cs
using Microsoft.AspNetCore.Mvc;
namespace Api;
[ApiController]
[LoginRequired]
[Route("ships")]
public class ShipController : ControllerBase
{
    private readonly CrewDb _db;
    public ShipController(CrewDb db) { _db = db; }
    [HttpDelete("{id}")]
    public IActionResult Drop(int id) { _db.Ships.Remove(_db.Ships.Find(id)); _db.SaveChanges(); return NoContent(); }
}
'''
WANT["markmw"] = {"DELETE /crews/{id}": ("REQUIRED", ""), "POST /crews": ("UNKNOWN", ""), "DELETE /ships/{id}": ("REQUIRED", "")}
_DRFA = r'''
=== requirements.txt
Django==5.0
djangorestframework==3.15
=== manage.py
import os
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')
=== shop/settings.py
INSTALLED_APPS = ['rest_framework', 'orders']
ROOT_URLCONF = 'shop.urls'
%s
=== shop/urls.py
from django.urls import path
from orders import views
urlpatterns = [
    path('orders/<int:pk>', views.OrderView.as_view()),
    path('refunds/<int:pk>', views.RefundView.as_view()),
    path('stock/<int:pk>', views.StockView.as_view()),
    path('notes/<int:pk>', views.note),
    path('memos/<int:pk>', views.memo),
]
=== orders/auth.py
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import BasePermission
from .models import Key


class KeyAuth(BaseAuthentication):
    def authenticate(self, request):
        key = Key.objects.filter(value=request.META.get('HTTP_X_KEY')).first()
        if key is None:
            raise AuthenticationFailed('key')
        return key.owner, key


class Everyone(BasePermission):
    def has_permission(self, request, view):
        return True
=== orders/views.py
from rest_framework.authentication import TokenAuthentication
from rest_framework.decorators import api_view, authentication_classes, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from .auth import Everyone, KeyAuth
from .models import Order


class OrderView(APIView):
    authentication_classes = [TokenAuthentication]

    def delete(self, request, pk):
        Order.objects.filter(pk=pk).delete()
        return Response(status=204)


class RefundView(APIView):
    authentication_classes = [KeyAuth]

    def delete(self, request, pk):
        Order.objects.filter(pk=pk).delete()
        return Response(status=204)


class StockView(APIView):
    permission_classes = [Everyone]

    def delete(self, request, pk):
        Order.objects.filter(pk=pk).delete()
        return Response(status=204)


@api_view(['DELETE'])
@authentication_classes([TokenAuthentication])
@permission_classes([IsAuthenticated])
def note(request, pk):
    Order.objects.filter(pk=pk).delete()
    return Response(status=204)


@api_view(['DELETE'])
@authentication_classes([TokenAuthentication])
def memo(request, pk):
    Order.objects.filter(pk=pk).delete()
    return Response(status=204)
=== orders/models.py
from django.db import models


class Order(models.Model):
    name = models.CharField(max_length=20)
'''
SRC["drfwho"], SRC["drfwhoset"] = _DRFA % "", _DRFA % "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}"
WANT["drfwho"] = {"DELETE /orders/<int:pk>": ("UNKNOWN", "auth-not-permission"), "DELETE /refunds/<int:pk>": ("REQUIRED", ""), "DELETE /stock/<int:pk>": ("UNKNOWN", "never-stops"),
                  "DELETE /notes/<int:pk>": ("REQUIRED", ""), "DELETE /memos/<int:pk>": ("UNKNOWN", "auth-not-permission")}
WANT["drfwhoset"] = {"DELETE /orders/<int:pk>": ("REQUIRED", ""), "DELETE /refunds/<int:pk>": ("REQUIRED", ""), "DELETE /stock/<int:pk>": ("UNKNOWN", "never-stops"),
                     "DELETE /memos/<int:pk>": ("REQUIRED", "")}

# ------------------------------------------------------------------ AWS: 적은 것이 그대로 먹는 경우와 아닌 경우
_BODY = r'''
=== template.yaml
Transform: AWS::Serverless-2016-10-31
Resources:
  Api:
    Type: AWS::Serverless::Api
    Properties:
      StageName: prod
      DefinitionBody: {swagger: "2.0", paths: {}}
      Auth: {DefaultAuthorizer: Pool, Authorizers: {Pool: {UserPoolArn: !GetAtt Users.Arn}}}
  GiveFn:
    Type: AWS::Serverless::Function
    Properties:
      Handler: src/coupons.give
      Runtime: nodejs20.x
      Events:
        Post: {Type: Api, Properties: {RestApiId: !Ref Api, Path: /coupons, Method: post, Auth: {Authorizer: NONE%s}}}
=== package.json
{"name": "coupons"}
=== src/coupons.js
const { DynamoDBDocumentClient, PutCommand } = require('@aws-sdk/lib-dynamodb');
const db = DynamoDBDocumentClient.from({});
exports.give = async (event) => {
  const { to, amount } = JSON.parse(event.body);
  await db.send(new PutCommand({ TableName: 'coupon', Item: { to, amount } }));
  return { statusCode: 201 };
};
'''
SRC["sambody"], SRC["sambodyopen"] = _BODY % "", _BODY % ", OverrideApiAuth: true"
WANT["sambody"], WANT["sambodyopen"] = {"POST /coupons": ("REQUIRED", "")}, {"POST /coupons": ("UNKNOWN", "way-anonymous")}
_URL = r'''
=== template.yaml
Resources:
  ExportFn:
    Type: AWS::Lambda::Function
    Properties:
      Handler: src/export.run
      Runtime: nodejs20.x
      CodeUri: .
  ExportUrl:
    Type: AWS::Lambda::Url
    Properties: {TargetFunctionArn: !Ref ExportFn, AuthType: NONE}
%s=== package.json
{"name": "export"}
=== src/export.js
const { DynamoDBDocumentClient, ScanCommand } = require('@aws-sdk/lib-dynamodb');
const db = DynamoDBDocumentClient.from({});
exports.run = async (event) => ({ statusCode: 200, body: JSON.stringify(await db.send(new ScanCommand({ TableName: 'member' }))) });
'''
SRC["urlshut"] = _URL % ""
SRC["urlopen"] = _URL % '''  ExportPermission:
    Type: AWS::Lambda::Permission
    Properties: {FunctionName: !Ref ExportFn, Action: "lambda:InvokeFunctionUrl", Principal: "*", FunctionUrlAuthType: NONE}
'''
WANT["urlshut"], WANT["urlopen"] = {"ANY /": ("REQUIRED", "")}, {"ANY /": ("UNKNOWN", "way-anonymous")}


SRC["struts"] = '''
=== pom.xml
<project><artifactId>dock</artifactId><dependencies><dependency><groupId>org.apache.struts</groupId><artifactId>struts2-core</artifactId><version>6.3.0</version></dependency></dependencies></project>
=== src/main/resources/struts.xml
<?xml version="1.0" encoding="UTF-8"?>
<struts>
  <constant name="struts.action.extension" value="do,action"/>
  <package name="guarded" extends="struts-default" abstract="true">
    <interceptors>
      <interceptor name="shift" class="com.x.dock.ShiftInterceptor"><param name="excludeMethods">tide</param></interceptor>
      <interceptor name="visit" class="com.x.dock.LoginLogInterceptor"/>
      <interceptor-stack name="shiftStack">
        <interceptor-ref name="shift"/>
        <interceptor-ref name="defaultStack"/>
      </interceptor-stack>
    </interceptors>
    <default-interceptor-ref name="shiftStack"/>
  </package>
  <package name="open" namespace="/open" extends="struts-default">
    <interceptors><interceptor name="visit" class="com.x.dock.LoginLogInterceptor"/></interceptors>
    <action name="visits" class="com.x.dock.VisitAction"><interceptor-ref name="visit"/><interceptor-ref name="defaultStack"/><result>/v.jsp</result></action>
  </package>
  <include file="struts-dock.xml"/>
</struts>
=== src/main/resources/struts-dock.xml
<struts>
  <package name="dock" namespace="/dock" extends="guarded">
    <action name="berths" class="com.x.dock.BerthAction" method="berths"><result>/b.jsp</result></action>
    <action name="upload" class="com.x.dock.BerthAction" method="upload">
      <interceptor-ref name="fileUpload"><param name="maximumSize">1024</param></interceptor-ref>
      <result>/b.jsp</result>
    </action>
    <action name="export" class="com.x.dock.BerthAction" method="export"><interceptor-ref name="shiftStack"/><result>/b.jsp</result></action>
    <action name="tide" class="com.x.dock.BerthAction" method="tide"><result>/b.jsp</result></action>
    <!-- <action name="ghost" class="com.x.dock.BerthAction" method="ghost"/> -->
    <action name="sweep" class="com.x.dock.BerthAction" method="sweep"><interceptor-ref name="shiftStack"><param name="shift.excludeMethods">sweep</param></interceptor-ref></action>
    <action name="crane_*" class="craneAction" method="{1}"><result>/c.jsp</result></action>
    <action name="moor" class="com.x.dock.BerthAction" method="moor"/>
    <action name="moorNow" class="com.x.dock.BerthAction" method="moor"><interceptor-ref name="defaultStack"/></action>
  </package>
</struts>
=== src/main/java/com/x/dock/ShiftInterceptor.java
package com.x.dock;
import com.opensymphony.xwork2.ActionInvocation;
import com.opensymphony.xwork2.interceptor.MethodFilterInterceptor;
import java.util.Map;
public class ShiftInterceptor extends MethodFilterInterceptor {
  @Override protected String doIntercept(ActionInvocation inv) throws Exception {
    Map<String, Object> session = inv.getInvocationContext().getSession();
    if (session.get("loginUser") == null) { return "gate"; }
    return inv.invoke();
  }
}
=== src/main/java/com/x/dock/LoginLogInterceptor.java
package com.x.dock;
import com.opensymphony.xwork2.ActionInvocation;
import com.opensymphony.xwork2.interceptor.AbstractInterceptor;
public class LoginLogInterceptor extends AbstractInterceptor {
  private VisitDao visits;
  public String intercept(ActionInvocation inv) throws Exception {
    Object crew = inv.getInvocationContext().getSession().get("loginUser");
    if (crew != null) { visits.insert(crew); }
    return inv.invoke();
  }
}
=== src/main/java/com/x/dock/BerthAction.java
package com.x.dock;
import com.opensymphony.xwork2.ActionSupport;
public class BerthAction extends ActionSupport {
  private String id; private BerthDao berths;
  public void setId(String id) { this.id = id; }
  public String berths() { berths.list(); return SUCCESS; }
  public String upload() { berths.insert(id); return SUCCESS; }
  public String export() { berths.export(id); return SUCCESS; }
  public String tide() { berths.tide(id); return SUCCESS; }
  public String ghost() { berths.delete(id); return SUCCESS; }
  public String sweep() { berths.delete(id); return SUCCESS; }
  public String moor() { berths.update(id); return SUCCESS; }
}
=== src/main/java/com/x/dock/CraneAction.java
package com.x.dock;
import com.opensymphony.xwork2.ActionSupport;
import org.springframework.stereotype.Controller;
@Controller("craneAction")
public class CraneAction extends ActionSupport {
  private String id; private CraneDao cranes;
  public String getId() { return id; }
  public String lift() { cranes.update(id); return SUCCESS; }
  public String drop() { cranes.delete(id); return SUCCESS; }
}
=== src/main/java/com/x/dock/VisitAction.java
package com.x.dock;
import com.opensymphony.xwork2.ActionSupport;
public class VisitAction extends ActionSupport {
  private VisitDao visits;
  public String execute() { visits.list(); return SUCCESS; }
}
'''
WANT["struts"] = {"ANY /dock/berths.do": ("REQUIRED", ""), "ANY /dock/upload.do": ("UNKNOWN", "own-stack"), "ANY /dock/export.do": ("REQUIRED", ""), "ANY /dock/tide.do": ("UNKNOWN", "own-stack"),
                  "ANY /dock/sweep.do": ("UNKNOWN", "own-stack"), "ANY /dock/crane_lift.do": ("REQUIRED", ""), "ANY /dock/crane_drop.do": ("REQUIRED", ""), "ANY /dock/moor.do": ("UNKNOWN", "own-stack"),
                  "ANY /open/visits.do": ("UNKNOWN", "")}


SRC["permverb"] = '''
=== requirements.txt
Django==5.0
djangorestframework==3.15
=== dock/settings.py
INSTALLED_APPS = ["rest_framework", "dock"]
ROOT_URLCONF = "dock.urls"
=== dock/permissions.py
from rest_framework import permissions
class CrewPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        elif request.method == "DELETE":
            return True
        else:
            return False
class StaffPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        if request.method in permissions.SAFE_METHODS:
            return True
        return bool(request.user and request.user.is_staff)
class HouseKeyPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        return request.headers.get("X-House-Key") == HOUSE_KEY
class DoorPermission(permissions.BasePermission):
    def has_permission(self, request, view):
        return check_door(request)
def check_door(request):
    return request.user.is_authenticated
=== dock/views.py
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from .permissions import CrewPermission, StaffPermission, HouseKeyPermission, DoorPermission
from .models import Berth
@api_view(["GET", "DELETE"])
@permission_classes((CrewPermission,))
def berth(request, berth_id):
    Berth.objects.filter(pk=berth_id).delete()
    return Response({})
@api_view(["GET", "DELETE"])
@permission_classes((StaffPermission,))
def crane(request, crane_id):
    Berth.objects.filter(pk=crane_id).delete()
    return Response({})
@api_view(["DELETE"])
@permission_classes((HouseKeyPermission,))
def shed(request, shed_id):
    Berth.objects.filter(pk=shed_id).delete()
    return Response({})
@api_view(["DELETE"])
@permission_classes((DoorPermission,))
def door(request, door_id):
    Berth.objects.filter(pk=door_id).delete()
    return Response({})
=== dock/urls.py
from django.urls import path
from . import views
urlpatterns = [
    path("berths/<int:berth_id>", views.berth),
    path("cranes/<int:crane_id>", views.crane),
    path("sheds/<int:shed_id>", views.shed),
    path("doors/<int:door_id>", views.door),
]
'''
WANT["permverb"] = {"GET,DELETE /berths/<int:berth_id>": ("UNKNOWN", "never-stops"), "GET,DELETE /cranes/<int:crane_id>": ("REQUIRED", ""), "DELETE /sheds/<int:shed_id>": ("REQUIRED", ""),
                    "DELETE /doors/<int:door_id>": ("REQUIRED", "")}


# ------------------------------------------------------------------ 같은 기능을 여러 주소로 연다: 한 곳에만 로그인 확인이 있다
SRC["twonode"] = r'''
=== package.json
{"name": "harbor", "dependencies": {"express": "4", "jsonwebtoken": "9"}}
=== db.js
const mysql = require('mysql');
module.exports = mysql.createPool({});
=== guard.js
const jwt = require('jsonwebtoken');
module.exports = function onlyCrew(req, res, next) {
  try { req.user = jwt.verify(req.headers.authorization, process.env.CREW_KEY); next(); } catch (e) { res.status(401).end(); }
};
=== shed.js
const router = require('express').Router();
const db = require('./db');
router.get('/sheds/:id', (req, res) => { db.query('select * from shed where id = ?', [req.params.id], (e, r) => res.json(r)); });
module.exports = router;
=== gate.js
const router = require('express').Router();
const db = require('./db');
router.get('/gates/:id', (req, res) => { db.query('select * from gate where id = ?', [req.params.id], (e, r) => res.json(r)); });
module.exports = router;
=== app.js
const express = require('express');
const onlyCrew = require('./guard');
const shed = require('./shed');
const gate = require('./gate');
const db = require('./db');
const app = express();
function crane(req, res) { db.query('select * from crane where id = ?', [req.params.id], (e, r) => res.json(r)); }
function pier(req, res) { db.query('select * from pier where id = ?', [req.params.id], (e, r) => res.json(r)); }
function dock(req, res) { db.query('select * from dock where id = ?', [req.params.id], (e, r) => res.json(r)); }
function tide(req, res) { db.query('select * from tide where id = ?', [req.params.id], (e, r) => res.json(r)); }
app.get('/v2/cranes/:id', onlyCrew, crane);
app.get('/old/cranes/:id', crane);
app.get('/old/piers/:id', pier);
app.get('/v2/piers/:id', onlyCrew, pier);
app.get('/v2/docks/:id', onlyCrew, dock);
app.get('/v3/docks/:id', onlyCrew, dock);
app.use('/crew', onlyCrew);
app.get('/crew/tides/:id', tide);
app.get('/open/tides/:id', tide);
app.use('/v2', onlyCrew, shed);
app.use('/old', shed);
app.use('/v2', onlyCrew, gate);
app.use('/v3', onlyCrew, gate);
app.listen(8080);
'''
WANT["twonode"] = {"GET /old/cranes/:id": ("UNKNOWN", "other-address"), "GET /v2/cranes/:id": ("REQUIRED", ""), "GET /old/piers/:id": ("UNKNOWN", "other-address"), "GET /v2/piers/:id": ("REQUIRED", ""),
                   "GET /v2/docks/:id": ("REQUIRED", ""), "GET /v3/docks/:id": ("REQUIRED", ""), "GET /open/tides/:id": ("UNKNOWN", "other-address"), "GET /crew/tides/:id": ("REQUIRED", ""),
                   "GET /old/sheds/:id": ("UNKNOWN", "other-address"), "GET /v2/sheds/:id": ("REQUIRED", ""), "GET /v2/gates/:id": ("REQUIRED", ""), "GET /v3/gates/:id": ("REQUIRED", "")}
# 앞단이 /v2 만 보낸다: 열려 있는 옛 주소는 밖에서 부를 수 없다
SRC["twofront"] = SRC["twonode"].replace("\n=== ", "\n=== harbor/").replace("\n=== harbor/", "\n=== harbor/", 1) + r'''=== front/nginx.conf
events {}
http {
  upstream harbor { server harbor:8080; }
  server {
    listen 443 ssl;
    server_name harbor.example.com;
    location /v2/ { proxy_pass http://harbor; }
  }
}
=== front/docker-compose.yml
services:
  harbor:
    build: ../harbor
  front:
    image: nginx:1.27
    ports: ["443:443"]
'''
WANT["twofront"] = {"GET /v2/cranes/:id": ("REQUIRED", ""), "GET /v2/docks/:id": ("REQUIRED", ""), "GET /v2/sheds/:id": ("REQUIRED", "")}

SRC["twodjango"] = r'''
=== requirements.txt
Django==4.2
=== harbor/settings.py
ROOT_URLCONF = "harbor.urls"
INSTALLED_APPS = ["django.contrib.auth"]
=== harbor/urls.py
from django.contrib.auth.decorators import login_required
from django.urls import path
from . import views

urlpatterns = [
    path("v2/cranes/<int:pk>/", login_required(views.crane)),
    path("old/cranes/<int:pk>/", views.crane),
    path("v2/docks/<int:pk>/", login_required(views.dock)),
    path("v3/docks/<int:pk>/", login_required(views.dock)),
]
=== harbor/views.py
from django.http import JsonResponse
from .models import Crane, Dock


def crane(request, pk):
    return JsonResponse({"name": Crane.objects.get(pk=pk).name})


def dock(request, pk):
    return JsonResponse({"name": Dock.objects.get(pk=pk).name})
'''
WANT["twodjango"] = {"ANY /old/cranes/<int:pk>": ("UNKNOWN", "other-address"), "ANY /v2/cranes/<int:pk>": ("REQUIRED", ""), "ANY /v2/docks/<int:pk>": ("REQUIRED", ""), "ANY /v3/docks/<int:pk>": ("REQUIRED", "")}

SRC["twospring"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.0'
  implementation 'org.springframework.boot:spring-boot-starter-security:3.2.0' }
=== src/main/java/kr/harbor/HarborApplication.java
package kr.harbor;
@SpringBootApplication
public class HarborApplication { public static void main(String[] a) { SpringApplication.run(HarborApplication.class, a); } }
=== src/main/java/kr/harbor/Security.java
package kr.harbor;
@Configuration
@EnableWebSecurity
public class Security {
  @Bean
  SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/api/**").authenticated().anyRequest().permitAll());
    return http.build();
  }
}
=== src/main/java/kr/harbor/CraneController.java
package kr.harbor;
@RestController
public class CraneController {
  private final CraneRepository cranes;
  CraneController(CraneRepository cranes) { this.cranes = cranes; }
  @GetMapping({"/api/cranes/{id}", "/old/cranes/{id}"})
  public Crane one(@PathVariable Long id) { return cranes.findById(id).orElseThrow(); }
  @GetMapping({"/api/docks/{id}", "/api/v1/docks/{id}"})
  public Crane two(@PathVariable Long id) { return cranes.findById(id).orElseThrow(); }
}
=== src/main/java/kr/harbor/CraneRepository.java
package kr.harbor;
public interface CraneRepository extends JpaRepository<Crane, Long> { }
'''
WANT["twospring"] = {"GET /old/cranes/{id}": ("PUBLIC", "other-address"), "GET /api/cranes/{id}": ("REQUIRED", ""), "GET /api/docks/{id}": ("REQUIRED", ""), "GET /api/v1/docks/{id}": ("REQUIRED", "")}

SRC["twolaravel"] = r'''
=== composer.json
{"require": {"laravel/framework": "^11.0"}}
=== artisan
<?php
=== routes/web.php
<?php
use App\Http\Controllers\CraneController;
use Illuminate\Support\Facades\Route;

Route::middleware('auth')->group(function () {
    Route::get('/v2/cranes/{id}', [CraneController::class, 'show']);
    Route::get('/v2/docks/{id}', [CraneController::class, 'dock']);
    Route::get('/v3/docks/{id}', [CraneController::class, 'dock']);
});
Route::get('/old/cranes/{id}', [CraneController::class, 'show']);
=== app/Http/Controllers/CraneController.php
<?php
namespace App\Http\Controllers;
use App\Models\Crane;

class CraneController extends Controller
{
    public function show($id) { return response()->json(Crane::findOrFail($id)); }
    public function dock($id) { return response()->json(Crane::findOrFail($id)); }
}
'''
WANT["twolaravel"] = {"GET /old/cranes/{id}": ("UNKNOWN", "other-address"), "GET /v2/cranes/{id}": ("REQUIRED", ""), "GET /v2/docks/{id}": ("REQUIRED", ""), "GET /v3/docks/{id}": ("REQUIRED", "")}

SRC["twofast"] = r'''
=== requirements.txt
fastapi==0.110
=== app/main.py
from fastapi import Depends, FastAPI, Header, HTTPException
from .crane import router as cranes
from .dock import router as docks
from .guard import only_crew

app = FastAPI()
app.include_router(cranes, prefix="/v2", dependencies=[Depends(only_crew)])
app.include_router(cranes, prefix="/old")
app.include_router(docks, prefix="/v2", dependencies=[Depends(only_crew)])
app.include_router(docks, prefix="/v3", dependencies=[Depends(only_crew)])
=== app/guard.py
import jwt
from fastapi import Header, HTTPException
from .conf import KEY


def only_crew(authorization: str = Header(...)):
    try:
        return jwt.decode(authorization, KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)
=== app/conf.py
import os
KEY = os.environ["CREW_KEY"]
=== app/crane.py
from fastapi import APIRouter
from .store import find

router = APIRouter()


@router.get("/cranes/{crane_id}")
def one(crane_id: int):
    return find("crane", crane_id)
=== app/dock.py
from fastapi import APIRouter
from .store import find

router = APIRouter()


@router.get("/docks/{dock_id}")
def dock(dock_id: int):
    return find("dock", dock_id)
=== app/store.py
def find(kind, key):
    return POOL.execute("select * from thing where kind = ? and id = ?", (kind, key)).fetchone()
'''
WANT["twofast"] = {"GET /old/cranes/{crane_id}": ("UNKNOWN", "other-address"), "GET /v2/cranes/{crane_id}": ("REQUIRED", ""), "GET /v2/docks/{dock_id}": ("REQUIRED", ""), "GET /v3/docks/{dock_id}": ("REQUIRED", "")}

SRC["twogin"] = r'''
=== go.mod
module harbor
go 1.22
require github.com/gin-gonic/gin v1.9.1
=== main.go
package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func onlyCrew() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, err := parseToken(c.GetHeader("Authorization")); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func crane(c *gin.Context) { c.JSON(200, load("crane", c.Param("id"))) }
func dock(c *gin.Context)  { c.JSON(200, load("dock", c.Param("id"))) }

func main() {
	r := gin.Default()
	v2 := r.Group("/v2")
	v2.Use(onlyCrew())
	v2.GET("/cranes/:id", crane)
	v2.GET("/docks/:id", dock)
	v3 := r.Group("/v3", onlyCrew())
	v3.GET("/docks/:id", dock)
	r.GET("/old/cranes/:id", crane)
	r.Run()
}
=== token.go
package main

import "github.com/golang-jwt/jwt/v5"

func parseToken(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil })
}
=== store.go
package main

func load(kind string, id string) any {
	return db.QueryRow("select body from thing where kind = $1 and id = $2", kind, id)
}
'''
WANT["twogin"] = {"GET /old/cranes/{id}": ("UNKNOWN", "other-address"), "GET /v2/cranes/{id}": ("REQUIRED", ""), "GET /v2/docks/{id}": ("REQUIRED", ""), "GET /v3/docks/{id}": ("REQUIRED", "")}

SRC["twoservlet"] = r'''
=== pom.xml
<project><packaging>war</packaging><dependencies><dependency><groupId>javax.servlet</groupId><artifactId>javax.servlet-api</artifactId><version>4.0.1</version></dependency></dependencies></project>
=== src/main/webapp/WEB-INF/web.xml
<web-app>
  <servlet><servlet-name>crane</servlet-name><servlet-class>kr.harbor.CraneServlet</servlet-class></servlet>
  <servlet-mapping><servlet-name>crane</servlet-name><url-pattern>/staff/crane</url-pattern><url-pattern>/crane.do</url-pattern></servlet-mapping>
  <servlet><servlet-name>dock</servlet-name><servlet-class>kr.harbor.DockServlet</servlet-class></servlet>
  <servlet-mapping><servlet-name>dock</servlet-name><url-pattern>/staff/dock</url-pattern><url-pattern>/staff/dock.do</url-pattern></servlet-mapping>
  <security-constraint>
    <web-resource-collection><web-resource-name>staff</web-resource-name><url-pattern>/staff/*</url-pattern></web-resource-collection>
    <auth-constraint><role-name>staff</role-name></auth-constraint>
  </security-constraint>
  <login-config><auth-method>FORM</auth-method></login-config>
</web-app>
=== src/main/java/kr/harbor/CraneServlet.java
package kr.harbor;
public class CraneServlet extends HttpServlet {
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { new CraneDao().remove(req.getParameter("id")); }
}
=== src/main/java/kr/harbor/DockServlet.java
package kr.harbor;
public class DockServlet extends HttpServlet {
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { new CraneDao().remove(req.getParameter("id")); }
}
=== src/main/java/kr/harbor/TideServlet.java
package kr.harbor;
@WebServlet(urlPatterns = {"/staff/tide", "/tide"})
public class TideServlet extends HttpServlet {
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException { new CraneDao().remove(req.getParameter("id")); }
}
=== src/main/java/kr/harbor/CraneDao.java
package kr.harbor;
public class CraneDao {
  void remove(String id) { jdbc.update("delete from crane where id = ?", id); }
}
'''
WANT["twoservlet"] = {"POST /tide": ("UNKNOWN", "other-address"), "POST /staff/tide": ("REQUIRED", ""), "POST /crane.do": ("UNKNOWN", "other-address"), "POST /staff/crane": ("REQUIRED", ""), "POST /staff/dock": ("REQUIRED", ""), "POST /staff/dock.do": ("REQUIRED", "")}


SRC["twoaio"] = r'''
=== requirements.txt
aiohttp==3.9
=== harbor/app.py
from aiohttp import web
from .guard import only_crew
from .views import CraneView, crane, dock, tide

routes = web.RouteTableDef()


@routes.view("/v2/boats/{id}")
class BoatView(web.View):
    async def get(self):
        return web.json_response(await self.request.app["db"].one("boat", self.request.match_info["id"]))


def make():
    app = web.Application()
    app.router.add_route("GET", "/v2/cranes/{id}", only_crew(crane))
    app.router.add_get("/old/cranes/{id}", crane)
    app.add_routes([web.get("/v2/docks/{id}", only_crew(dock)), web.route("GET", "/v3/docks/{id}", only_crew(dock)), web.view("/v2/sheds/{id}", CraneView)])
    tides = app.router.add_resource("/v2/tides/{id}")
    tides.add_route("GET", only_crew(tide))
    app.add_routes(routes)
    return app
=== harbor/guard.py
import jwt
from aiohttp import web
from .conf import KEY


def only_crew(handler):
    async def inner(request):
        try:
            request["crew"] = jwt.decode(request.headers.get("Authorization", ""), KEY, algorithms=["HS256"])
        except jwt.PyJWTError:
            raise web.HTTPUnauthorized()
        return await handler(request)
    return inner
=== harbor/conf.py
import os
KEY = os.environ["CREW_KEY"]
=== harbor/views.py
from aiohttp import web


async def crane(request):
    return web.json_response(await request.app["db"].one("crane", request.match_info["id"]))


async def dock(request):
    return web.json_response(await request.app["db"].one("dock", request.match_info["id"]))


async def tide(request):
    return web.json_response(await request.app["db"].one("tide", request.match_info["id"]))


class CraneView(web.View):
    async def delete(self):
        await self.request.app["db"].drop("shed", self.request.match_info["id"])
        return web.Response(status=204)
'''
WANT["twoaio"] = {"GET /old/cranes/{id}": ("UNKNOWN", "other-address"), "GET /v2/cranes/{id}": ("REQUIRED", ""), "GET /v2/docks/{id}": ("REQUIRED", ""), "GET /v3/docks/{id}": ("REQUIRED", ""),
                  "DELETE /v2/sheds/{id}": ("UNKNOWN", ""), "GET /v2/tides/{id}": ("REQUIRED", ""), "GET /v2/boats/{id}": ("UNKNOWN", "")}


def write(top: Path, text: str) -> None:
    for part in text.split("\n=== ")[1:]:
        name, _, body = part.partition("\n")
        p = top / name.strip()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")


def graph_of(top: Path, cache: Path):
    from analyzer.code import graph as G
    from analyzer.inventory import scan_repo
    from analyzer.repos import find_repos
    with contextlib.redirect_stdout(io.StringIO()):
        repos = find_repos(top)
        files = [Path(G.extract_repo(str(r), str(top), str(cache))) for r in repos]
        g = G.Graph(top, {r.relative_to(top).as_posix(): scan_repo(r, top) for r in repos})
        g.load(files)
        g.build()
    return g


def judge(top: Path, cache: Path) -> dict:
    """폴더 하나를 읽어 진입점마다 (판정, 돌지 않는 검사의 종류들, 설명)"""
    g, out = graph_of(top, cache), {}
    for e in reversed(g.registrations()):                    # 대표 주소가 나중에 적혀 이긴다
        a = e.get("judged") or g.auth[e["fid"]]
        out[f"{e['method']} {e['path']}"] = (a["status"], [x["kind"] for x in e.get("gate_off") or []], ((a.get("decisive") or {}).get("detail") or "")[:90],
                                             " / ".join(x["detail"] for x in e.get("gate_off") or []))
    return out


def main() -> int:
    td, bad, n = tmpdir.make("ca_gate_"), [], 0
    only = sys.argv[1:]
    for name, text in SRC.items():
        if only and name not in only:
            continue
        write(td / name, text)
        got = judge(td / name, td / ("cache_" + name))
        if only:
            print(name, *(f"\n  {k:34} {v}" for k, v in got.items()), sep="")
        for k, (st, kind) in WANT[name].items():
            n += 1
            have = got.get(k)
            if have is None:
                bad.append(f"{name}: {k} 를 찾지 못함 (찾은 것: {', '.join(got)})")
            elif have[0] != st or (kind not in have[1] if kind else have[1]):
                bad.append(f"{name}: {k} → {have[0]} {have[1]} (바란 것 {st} {kind or '말 없음'}) {have[2]} {have[3][:160]}")
    print(f"문을 지나는가: 스택 {len(only or SRC)}가지, 주소 {n}개 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
