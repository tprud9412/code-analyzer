"""공통 검사가 주소를 보고 빼 주는 것을 읽는가: 빼 둔 주소는 공개, 나머지는 로그인 필요, 정해 둔 주소만 보는 검사면 그 밖은 모름

  python tests/exempt_test.py            python tests/exempt_test.py spring_filter      (하나만, 판정을 모두 찍는다)

SRC 의 한 덩이가 파일 하나다 (=== 경로). WANT: 묶음 → {"메서드 주소": (판정, 돌지 않는 검사의 종류)}
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

sys.stdout.reconfigure(encoding="utf-8")
SRC, WANT = {}, {}
R, U, P, L = "REQUIRED", "UNKNOWN", "PUBLIC", "LIKELY"

# ------------------------------------------------------------------ 자바스크립트
SRC["express"] = r'''
=== package.json
{"name": "desk", "dependencies": {"express": "4.18.2", "jsonwebtoken": "9.0.2"}}
=== app.js
const express = require('express');
const jwt = require('jsonwebtoken');
const { OPEN, SHARED } = require('./open');
const db = require('./db');
const app = express();

app.use((req, res, next) => {
  if (OPEN.includes(req.path)) return next();
  if (SHARED.some((p) => req.path.startsWith(p))) return next();
  if (/^\/health(z)?$/.test(req.path)) return next();
  try {
    req.member = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), process.env.KEY);
  } catch (e) {
    return res.status(401).end();
  }
  next();
});

app.post('/login', async (req, res) => res.json(await db.query('select id from member where name = $1', [req.body.name])));
app.get('/shared/:key', async (req, res) => res.json(await db.query('select * from doc where key = $1', [req.params.key])));
app.get('/health', (req, res) => res.json({ ok: true }));
app.get('/docs', async (req, res) => res.json(await db.query('select * from doc')));
app.delete('/docs/:id', async (req, res) => res.json(await db.query('delete from doc where id = $1', [req.params.id])));
app.get('/sharedocs', async (req, res) => res.json(await db.query('select * from doc where shared')));
app.listen(3000);
=== open.js
const OPEN = ['/login', '/join'];
const SHARED = ['/shared/'];
module.exports = { OPEN, SHARED };
=== db.js
const { Pool } = require('pg');
module.exports = new Pool();
'''
WANT["express"] = {"POST /login": (P, ""), "GET /shared/:key": (P, ""), "GET /health": (P, ""), "GET /docs": (R, ""), "DELETE /docs/:id": (R, ""), "GET /sharedocs": (R, "")}

# 라우터 안에서는 앞 주소가 떨어진 req.path 를 본다
SRC["express_base"] = r'''
=== package.json
{"name": "desk", "dependencies": {"express": "4.18.2", "jsonwebtoken": "9.0.2"}}
=== app.js
const express = require('express');
const api = require('./api');
const app = express();
app.use('/api', api);
app.listen(3000);
=== api.js
const express = require('express');
const lock = require('./lock');
const db = require('./db');
const router = express.Router();
router.use(lock);
router.post('/login', async (req, res) => res.json(await db.query('select id from member where name = $1', [req.body.name])));
router.post('/join', async (req, res) => res.json(await db.query('insert into member(name) values ($1)', [req.body.name])));
router.get('/crews', async (req, res) => res.json(await db.query('select * from crew')));
module.exports = router;
=== lock.js
const jwt = require('jsonwebtoken');
module.exports = function lock(req, res, next) {
  switch (req.path) {
    case '/login':
      return next();
    default:
  }
  if (req.originalUrl.split('?')[0] === '/api/join') return next();
  jwt.verify(req.get('x-token'), process.env.KEY, (err, member) => {
    if (err) return res.sendStatus(401);
    req.member = member;
    next();
  });
};
=== db.js
const { Pool } = require('pg');
module.exports = new Pool();
'''
WANT["express_base"] = {"POST /api/login": (P, ""), "POST /api/join": (P, ""), "GET /api/crews": (R, "")}

# 정해 둔 주소만 확인하는 검사
SRC["express_only"] = r'''
=== package.json
{"name": "desk", "dependencies": {"express": "4.18.2", "jsonwebtoken": "9.0.2"}}
=== app.js
const express = require('express');
const jwt = require('jsonwebtoken');
const db = require('./db');
const app = express();
const CLOSED = ['/staff', '/money'];

function staffLock(req, res, next) {
  if (!CLOSED.some((p) => req.path.startsWith(p))) return next();
  try {
    req.staff = jwt.verify(req.get('x-token'), process.env.KEY);
  } catch (e) {
    return res.status(401).end();
  }
  next();
}
app.use(staffLock);
app.get('/staff/list', async (req, res) => res.json(await db.query('select * from staff')));
app.delete('/money/:id', async (req, res) => res.json(await db.query('delete from money where id = $1', [req.params.id])));
app.delete('/docs/:id', async (req, res) => res.json(await db.query('delete from doc where id = $1', [req.params.id])));
app.listen(3000);
=== db.js
const { Pool } = require('pg');
module.exports = new Pool();
'''
WANT["express_only"] = {"GET /staff/list": (R, ""), "DELETE /money/:id": (R, ""), "DELETE /docs/:id": (U, "")}

SRC["koa"] = r'''
=== package.json
{"name": "desk", "dependencies": {"koa": "2.15.0", "@koa/router": "12.0.1", "jsonwebtoken": "9.0.2"}}
=== app.js
const Koa = require('koa');
const Router = require('@koa/router');
const jwt = require('jsonwebtoken');
const db = require('./db');
const app = new Koa();
const router = new Router();
const OPEN = new Set(['/login', '/join']);

app.use(async (ctx, next) => {
  if (OPEN.has(ctx.path) || ctx.path.startsWith('/open/')) {
    return next();
  }
  try {
    ctx.state.member = jwt.verify(ctx.get('x-token'), process.env.KEY);
  } catch (e) {
    ctx.throw(401);
  }
  await next();
});
router.post('/login', async (ctx) => { ctx.body = await db.query('select id from member where name = $1', [ctx.request.body.name]); });
router.get('/open/:key', async (ctx) => { ctx.body = await db.query('select * from doc where key = $1', [ctx.params.key]); });
router.delete('/docs/:id', async (ctx) => { ctx.body = await db.query('delete from doc where id = $1', [ctx.params.id]); });
app.use(router.routes());
app.listen(3000);
=== db.js
const { Pool } = require('pg');
module.exports = new Pool();
'''
WANT["koa"] = {"POST /login": (P, ""), "GET /open/:key": (P, ""), "DELETE /docs/:id": (R, "")}

SRC["fastify"] = r'''
=== package.json
{"name": "desk", "dependencies": {"fastify": "4.26.0", "@fastify/jwt": "8.0.0"}}
=== app.js
const app = require('fastify')();
const db = require('./db');
app.register(require('@fastify/jwt'), { secret: process.env.KEY });
const open = { '/login': true, '/join': true };

app.addHook('onRequest', async (request, reply) => {
  if (open[request.routeOptions.url]) return;
  try {
    await request.jwtVerify();
  } catch (err) {
    return reply.code(401).send({ message: 'no' });
  }
});
app.post('/login', async (request) => db.query('select id from member where name = $1', [request.body.name]));
app.delete('/docs/:id', async (request) => db.query('delete from doc where id = $1', [request.params.id]));
app.listen({ port: 3000 });
=== db.js
const { Pool } = require('pg');
module.exports = new Pool();
'''
WANT["fastify"] = {"POST /login": (P, ""), "DELETE /docs/:id": (R, "")}

# ------------------------------------------------------------------ 자바 · 코틀린
SPRING = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.0'
  implementation 'io.jsonwebtoken:jjwt-api:0.12.3' }
=== src/main/java/kr/desk/DeskApplication.java
package kr.desk;
@SpringBootApplication
public class DeskApplication { public static void main(String[] a) { SpringApplication.run(DeskApplication.class, a); } }
=== src/main/java/kr/desk/DocController.java
package kr.desk;
@RestController
public class DocController {
  private final JdbcTemplate jdbc;
  DocController(JdbcTemplate jdbc) { this.jdbc = jdbc; }
  @PostMapping("/login")
  public Map<String, Object> login(@RequestBody LoginForm form) { return jdbc.queryForMap("SELECT id FROM member WHERE name = ?", form.name()); }
  @GetMapping("/open/{key}")
  public Map<String, Object> open(@PathVariable String key) { return jdbc.queryForMap("SELECT * FROM doc WHERE k = ?", key); }
  @GetMapping("/staff/list")
  public List<Map<String, Object>> staff() { return jdbc.queryForList("SELECT * FROM staff"); }
  @DeleteMapping("/docs/{id}")
  public void drop(@PathVariable long id) { jdbc.update("DELETE FROM doc WHERE id = ?", id); }
}
'''
SRC["spring_filter"] = SPRING + r'''
=== src/main/java/kr/desk/TokenFilter.java
package kr.desk;
@Component
public class TokenFilter extends OncePerRequestFilter {
  private static final List<String> OPEN = List.of("/login", "/open/**");
  private final AntPathMatcher matcher = new AntPathMatcher();
  private final TokenReader reader;
  TokenFilter(TokenReader reader) { this.reader = reader; }
  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return OPEN.stream().anyMatch(p -> matcher.match(p, request.getServletPath()));
  }
  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
    String token = request.getHeader("Authorization");
    if (token == null || !reader.verify(token)) {
      response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
      return;
    }
    chain.doFilter(request, response);
  }
}
=== src/main/java/kr/desk/TokenReader.java
package kr.desk;
@Component
public class TokenReader {
  private final SecretKey key = Keys.hmacShaKeyFor(System.getenv("KEY").getBytes());
  public boolean verify(String token) {
    try {
      Jwts.parser().verifyWith(key).build().parseSignedClaims(token);
      return true;
    } catch (JwtException e) {
      return false;
    }
  }
}
'''
WANT["spring_filter"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "GET /staff/list": (R, ""), "DELETE /docs/{id}": (R, "")}

# 세션을 보는 서블릿 필터. 빼는 목록을 도우미에서 견준다
SRC["spring_list"] = SPRING + r'''
=== src/main/java/kr/desk/WebConfig.java
package kr.desk;
@Configuration
public class WebConfig {
  @Bean
  public FilterRegistrationBean<Filter> memberFilter() {
    FilterRegistrationBean<Filter> bean = new FilterRegistrationBean<>();
    bean.setFilter(new MemberFilter());
    bean.setOrder(1);
    bean.addUrlPatterns("/*");
    return bean;
  }
}
=== src/main/java/kr/desk/MemberFilter.java
package kr.desk;
public class MemberFilter implements Filter {
  private static final String[] whitelist = {"/", "/login", "/open/*", "/css/*"};
  @Override
  public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
    HttpServletRequest httpRequest = (HttpServletRequest) request;
    String requestURI = httpRequest.getRequestURI();
    HttpServletResponse httpResponse = (HttpServletResponse) response;
    if (isGuarded(requestURI)) {
      HttpSession session = httpRequest.getSession(false);
      if (session == null || session.getAttribute("member") == null) {
        httpResponse.sendRedirect("/login?back=" + requestURI);
        return;
      }
    }
    chain.doFilter(request, response);
  }
  private boolean isGuarded(String requestURI) {
    return !PatternMatchUtils.simpleMatch(whitelist, requestURI);
  }
}
'''
WANT["spring_list"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "GET /staff/list": (R, ""), "DELETE /docs/{id}": (R, "")}

# 목록을 하나씩 돌며 견주는 필터 · 관리자 주소만 보는 인터셉터
SRC["spring_loop"] = SPRING + r'''
=== src/main/java/kr/desk/WebConfig.java
package kr.desk;
@Configuration
public class WebConfig implements WebMvcConfigurer {
  @Override
  public void addInterceptors(InterceptorRegistry registry) { registry.addInterceptor(new StaffInterceptor()).addPathPatterns("/**"); }
}
=== src/main/java/kr/desk/StaffInterceptor.java
package kr.desk;
public class StaffInterceptor implements HandlerInterceptor {
  private static final String[] CLOSED = {"/staff/", "/money/"};
  @Override
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
    String uri = request.getRequestURI().substring(request.getContextPath().length());
    boolean closed = false;
    for (String p : CLOSED) {
      if (uri.startsWith(p)) {
        closed = true;
        break;
      }
    }
    if (!closed) {
      return true;
    }
    if (request.getSession().getAttribute("staff") == null) {
      response.sendRedirect("/login");
      return false;
    }
    return true;
  }
}
'''
WANT["spring_loop"] = {"POST /login": (U, ""), "GET /open/{key}": (U, ""), "GET /staff/list": (R, ""), "DELETE /docs/{id}": (U, "")}

SRC["kotlin_filter"] = r'''
=== build.gradle.kts
dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.2.0") }
=== src/main/kotlin/kr/desk/DeskApplication.kt
package kr.desk
@SpringBootApplication
class DeskApplication
fun main(args: Array<String>) { runApplication<DeskApplication>(*args) }
=== src/main/kotlin/kr/desk/DocController.kt
package kr.desk
@RestController
class DocController(private val jdbc: JdbcTemplate) {
  @PostMapping("/login")
  fun login(@RequestBody form: LoginForm): Map<String, Any> = jdbc.queryForMap("SELECT id FROM member WHERE name = ?", form.name)
  @GetMapping("/open/{key}")
  fun open(@PathVariable key: String): Map<String, Any> = jdbc.queryForMap("SELECT * FROM doc WHERE k = ?", key)
  @DeleteMapping("/docs/{id}")
  fun drop(@PathVariable id: Long) { jdbc.update("DELETE FROM doc WHERE id = ?", id) }
}
=== src/main/kotlin/kr/desk/MemberFilter.kt
package kr.desk
private val OPEN = listOf("/login", "/open/")
@Component
class MemberFilter : OncePerRequestFilter() {
  override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
    if (OPEN.any { request.requestURI.startsWith(it) }) {
      chain.doFilter(request, response)
      return
    }
    if (request.getSession(false)?.getAttribute("member") == null) {
      response.sendError(401)
      return
    }
    chain.doFilter(request, response)
  }
}
'''
WANT["kotlin_filter"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "DELETE /docs/{id}": (R, "")}

# ------------------------------------------------------------------ 파이썬
SRC["flask"] = r'''
=== requirements.txt
flask==3.0.0
=== app/__init__.py
from flask import Flask, request, session, redirect, url_for
from .boats import boats
from .auth import auth

app = Flask(__name__)
app.register_blueprint(boats, url_prefix="/boats")
app.register_blueprint(auth)
OPEN = ("auth.login", "static")


@app.before_request
def need_member():
    if request.endpoint in OPEN:
        return
    if request.path.startswith("/share/"):
        return
    if "member_id" not in session:
        return redirect(url_for("auth.login"))


@app.route("/share/<key>")
def share(key):
    return find("doc", key)


@app.route("/money/<int:money_id>", methods=["DELETE"])
def drop_money(money_id):
    return drop("money", money_id)
=== app/auth.py
from flask import Blueprint, request, session
from .db import run
auth = Blueprint("auth", __name__)


@auth.route("/login", methods=["POST"])
def login():
    row = run("select id from member where name = ?", (request.form["name"],))
    session["member_id"] = row["id"]
    return "ok"
=== app/boats.py
from flask import Blueprint
from .db import run
boats = Blueprint("boats", __name__)


@boats.route("/<int:boat_id>", methods=["DELETE"])
def drop(boat_id):
    run("delete from boat where id = ?", (boat_id,))
    return "ok"
=== app/db.py
import sqlite3


def run(sql, args):
    with sqlite3.connect("desk.db") as con:
        return con.execute(sql, args).fetchone()
'''
WANT["flask"] = {"POST /login": (P, ""), "ANY /share/<key>": (P, ""), "DELETE /money/<int:money_id>": (R, ""), "DELETE /boats/<int:boat_id>": (R, "")}

# ------------------------------------------------------------------ 앱 전체에 거는 검사
PY_DB = r'''
=== app/db.py
import sqlite3


def run(sql, args=()):
    with sqlite3.connect("desk.db") as con:
        return con.execute(sql, args).fetchall()
'''
SRC["fastapi_http"] = r'''
=== requirements.txt
fastapi==0.110.0
pyjwt==2.8.0
=== app/main.py
import os
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from .docs import router
from .db import run

app = FastAPI()
app.include_router(router, prefix="/docs")
OPEN = {"/login", "/health"}


@app.middleware("http")
async def lock(request: Request, call_next):
    if request.url.path in OPEN or request.url.path.startswith("/open/"):
        return await call_next(request)
    try:
        request.state.member = jwt.decode(request.headers.get("x-token", ""), os.environ["KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        return JSONResponse({"detail": "no"}, status_code=401)
    return await call_next(request)


@app.post("/login")
def login(name: str):
    return run("select id from member where name = ?", (name,))


@app.get("/open/{key}")
def open_doc(key: str):
    return run("select * from doc where key = ?", (key,))
=== app/docs.py
from fastapi import APIRouter
from .db import run
router = APIRouter()


@router.delete("/{doc_id}")
def drop(doc_id: int):
    return run("delete from doc where id = ?", (doc_id,))
''' + PY_DB
WANT["fastapi_http"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "DELETE /docs/{doc_id}": (R, "")}

# 시간을 재는 것 · 클래스로 만든 것 · 따로 붙인 앱
SRC["starlette"] = r'''
=== requirements.txt
fastapi==0.110.0
pyjwt==2.8.0
=== app/main.py
import time
from fastapi import FastAPI
from .lock import LockMiddleware, TimerMiddleware
from .docs import router
from .hook import hook_app

app = FastAPI()
app.add_middleware(TimerMiddleware)
staff = FastAPI()
staff.add_middleware(LockMiddleware, skip=["/staff/ping"])
staff.include_router(router)
app.mount("/staff", staff)
app.mount("/hook", hook_app)


@app.get("/pong")
def pong():
    return {"ok": True}
=== app/lock.py
import os
import time
import jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


class LockMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, skip=()):
        super().__init__(app)
        self.skip = skip

    async def dispatch(self, request, call_next):
        head = request.headers.get("Authorization")
        if not head:
            return JSONResponse({"detail": "no"}, status_code=401)
        try:
            request.state.member = jwt.decode(head.removeprefix("Bearer "), os.environ["KEY"], algorithms=["HS256"])
        except jwt.InvalidTokenError:
            return JSONResponse({"detail": "no"}, status_code=401)
        return await call_next(request)


class TimerMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        began = time.time()
        response = await call_next(request)
        response.headers["X-Took"] = str(time.time() - began)
        return response
=== app/docs.py
from fastapi import APIRouter
from .db import run
router = APIRouter()


@router.delete("/docs/{doc_id}")
def drop(doc_id: int):
    return run("delete from doc where id = ?", (doc_id,))
=== app/hook.py
from fastapi import FastAPI
from .db import run
hook_app = FastAPI()


@hook_app.post("/paid")
def paid(order_id: int):
    return run("update orders set paid = 1 where id = ?", (order_id,))
''' + PY_DB
WANT["starlette"] = {"DELETE /staff/docs/{doc_id}": (R, ""), "POST /hook/paid": (U, ""), "GET /pong": (U, "")}

SRC["django"] = r'''
=== requirements.txt
Django==4.2
=== manage.py
import os
import sys
from django.core.management import execute_from_command_line
if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "shop.settings")
    execute_from_command_line(sys.argv)
=== shop/settings.py
ROOT_URLCONF = "shop.urls"
LOGIN_URL = "/login/"
LOGIN_EXEMPT = ["/login/", "/join/"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "shop.middleware.timer",
    "shop.middleware.MemberGate",
]
=== shop/middleware.py
import time
from django.conf import settings
from django.shortcuts import redirect


def timer(get_response):
    def middleware(request):
        began = time.time()
        response = get_response(request)
        response["X-Took"] = str(time.time() - began)
        return response
    return middleware


class MemberGate:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not request.user.is_authenticated and request.path_info not in settings.LOGIN_EXEMPT and not request.path_info.startswith("/open/"):
            return redirect(settings.LOGIN_URL)
        return self.get_response(request)
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [
    path("login/", views.login_view),
    path("open/<slug:key>/", views.open_doc),
    path("docs/<int:doc_id>/drop/", views.drop_doc),
]
=== shop/views.py
from django.db import connection
from django.http import JsonResponse


def login_view(request):
    with connection.cursor() as cur:
        cur.execute("select id from member where name = %s", [request.POST["name"]])
        request.session["member_id"] = cur.fetchone()[0]
    return JsonResponse({"ok": True})


def open_doc(request, key):
    with connection.cursor() as cur:
        cur.execute("select * from doc where key = %s", [key])
        return JsonResponse({"rows": cur.fetchall()})


def drop_doc(request, doc_id):
    with connection.cursor() as cur:
        cur.execute("delete from doc where id = %s", [doc_id])
    return JsonResponse({"ok": True})
'''
WANT["django"] = {"ANY /login": (P, ""), "ANY /open/<slug:key>": (P, ""), "ANY /docs/<int:doc_id>/drop": (R, "")}

SRC["aiohttp"] = r'''
=== requirements.txt
aiohttp==3.9.3
pyjwt==2.8.0
=== app/main.py
import os
import jwt
from aiohttp import web
from .db import run


@web.middleware
async def lock(request, handler):
    if request.path in ("/login", "/health"):
        return await handler(request)
    try:
        request["member"] = jwt.decode(request.headers.get("X-Token", ""), os.environ["KEY"], algorithms=["HS256"])
    except jwt.PyJWTError:
        raise web.HTTPUnauthorized()
    return await handler(request)


async def login(request):
    form = await request.post()
    return web.json_response(run("select id from member where name = ?", (form["name"],)))


async def drop(request):
    return web.json_response(run("delete from doc where id = ?", (request.match_info["id"],)))


def make():
    app = web.Application(middlewares=[lock])
    app.router.add_post("/login", login)
    app.router.add_delete("/docs/{id}", drop)
    return app
''' + PY_DB
WANT["aiohttp"] = {"POST /login": (P, ""), "DELETE /docs/{id}": (R, "")}

SRC["aspnet"] = r'''
=== Api.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
=== Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<DeskDb>();
var app = builder.Build();
app.UseMiddleware<ApiKeyMiddleware>();
app.MapPost("/login", (LoginForm form, DeskDb db) => db.Members.Where(m => m.Name == form.Name).ToList());
app.MapGet("/health", () => "ok");
app.MapDelete("/docs/{id}", (int id, DeskDb db) => { db.Docs.Remove(db.Docs.Find(id)); db.SaveChanges(); });
app.Run();
=== ApiKeyMiddleware.cs
namespace Api;
public class ApiKeyMiddleware
{
    private static readonly string[] Open = { "/login", "/health" };
    private readonly RequestDelegate _next;
    private readonly IConfiguration _conf;
    public ApiKeyMiddleware(RequestDelegate next, IConfiguration conf) { _next = next; _conf = conf; }
    public async Task InvokeAsync(HttpContext context)
    {
        if (Open.Any(p => context.Request.Path.StartsWithSegments(p)))
        {
            await _next(context);
            return;
        }
        if (!context.Request.Headers.TryGetValue("X-Api-Key", out var key) || !string.Equals(key, _conf["ApiKey"]))
        {
            context.Response.StatusCode = 401;
            return;
        }
        await _next(context);
    }
}
'''
WANT["aspnet"] = {"POST /login": (P, ""), "GET /health": (P, ""), "DELETE /docs/{id}": (R, "")}

SRC["aspnet_when"] = r'''
=== Api.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
=== Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<DeskDb>();
var app = builder.Build();
app.UseWhen(context => context.Request.Path.StartsWithSegments("/staff"), branch => branch.UseMiddleware<StaffMiddleware>());
app.MapGet("/staff/list", (DeskDb db) => db.Staff.ToList());
app.MapDelete("/docs/{id}", (int id, DeskDb db) => { db.Docs.Remove(db.Docs.Find(id)); db.SaveChanges(); });
app.Run();
=== StaffMiddleware.cs
namespace Api;
public class StaffMiddleware
{
    private readonly RequestDelegate _next;
    public StaffMiddleware(RequestDelegate next) { _next = next; }
    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Session.GetString("staff") == null)
        {
            context.Response.Redirect("/login");
            return;
        }
        await _next(context);
    }
}
'''
WANT["aspnet_when"] = {"GET /staff/list": (R, ""), "DELETE /docs/{id}": (U, "")}

NEST = r'''
=== package.json
{"name": "desk", "dependencies": {"@nestjs/core": "10.3.0", "@nestjs/common": "10.3.0", "jsonwebtoken": "9.0.2", "pg": "8.11.3"}}
=== src/main.ts
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  await app.listen(3000);
}
bootstrap();
=== src/lock.middleware.ts
import { Injectable, NestMiddleware, UnauthorizedException } from '@nestjs/common';
import * as jwt from 'jsonwebtoken';
@Injectable()
export class LockMiddleware implements NestMiddleware {
  use(req: any, res: any, next: () => void) {
    try {
      req.member = jwt.verify((req.headers.authorization || '').slice(7), process.env.KEY);
    } catch (e) {
      throw new UnauthorizedException();
    }
    next();
  }
}
=== src/doc.controller.ts
import { Body, Controller, Delete, Get, Param, Post } from '@nestjs/common';
import { Pool } from 'pg';
const db = new Pool();
@Controller()
export class DocController {
  @Post('login')
  login(@Body() form: any) { return db.query('select id from member where name = $1', [form.name]); }
  @Get('open/:key')
  open(@Param('key') key: string) { return db.query('select * from doc where key = $1', [key]); }
  @Delete('docs/:id')
  drop(@Param('id') id: string) { return db.query('delete from doc where id = $1', [id]); }
}
'''
SRC["nest"] = NEST + r'''
=== src/app.module.ts
import { MiddlewareConsumer, Module, NestModule, RequestMethod } from '@nestjs/common';
import { LockMiddleware } from './lock.middleware';
import { DocController } from './doc.controller';
@Module({ controllers: [DocController] })
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer
      .apply(LockMiddleware)
      .exclude({ path: 'login', method: RequestMethod.POST }, 'open/(.*)')
      .forRoutes('*');
  }
}
'''
WANT["nest"] = {"POST /login": (U, ""), "GET /open/:key": (U, ""), "DELETE /docs/:id": (R, "")}

NEXT = r'''
=== package.json
{"name": "desk", "dependencies": {"next": "14.2.3", "jose": "5.2.0", "pg": "8.11.3"}}
=== src/lib/db.ts
import { Pool } from 'pg';
export const db = new Pool();
=== src/app/api/login/route.ts
import { db } from '../../../lib/db';
export async function POST(req: Request) { const form = await req.json(); return Response.json(await db.query('select id from member where name = $1', [form.name])); }
=== src/app/api/docs/[id]/route.ts
import { db } from '../../../../lib/db';
export async function DELETE(req: Request, { params }) { return Response.json(await db.query('delete from doc where id = $1', [params.id])); }
=== src/app/api/health/route.ts
export async function GET() { return Response.json({ ok: true }); }
'''
SRC["next_list"] = NEXT + r'''
=== src/middleware.ts
import { NextRequest, NextResponse } from 'next/server';
import { jwtVerify } from 'jose';
const OPEN = ['/api/login', '/login'];
export async function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;
  if (OPEN.some((p) => pathname.startsWith(p))) {
    return NextResponse.next();
  }
  try {
    await jwtVerify(req.cookies.get('desk')?.value ?? '', new TextEncoder().encode(process.env.KEY));
  } catch (e) {
    return NextResponse.json({ message: 'no' }, { status: 401 });
  }
  return NextResponse.next();
}
export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico|api/health).*)'] };
'''
WANT["next_list"] = {"POST /api/login": (P, ""), "DELETE /api/docs/{id}": (R, ""), "GET /api/health": (U, "")}

# 언어만 고르는 미들웨어 · 쿠키가 있는지만 보는 미들웨어
SRC["next_lang"] = NEXT + r'''
=== src/middleware.ts
import { NextRequest, NextResponse } from 'next/server';
const LANGS = ['ko', 'en'];
export function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;
  if (LANGS.some((l) => pathname.startsWith(`/${l}/`)) || pathname.startsWith('/api')) return;
  return NextResponse.redirect(new URL(`/ko${pathname}`, req.url));
}
'''
WANT["next_lang"] = {"POST /api/login": (U, ""), "DELETE /api/docs/{id}": (U, "")}
SRC["next_cookie"] = NEXT + r'''
=== src/middleware.ts
import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
export function middleware(request: NextRequest) {
  const session = request.cookies.get('session');
  if (!session && !request.nextUrl.pathname.startsWith('/api/login')) {
    return NextResponse.redirect(new URL('/login', request.url));
  }
  return NextResponse.next();
}
'''
WANT["next_cookie"] = {"POST /api/login": (P, ""), "DELETE /api/docs/{id}": (U, "never-stops")}

SRC["svelte"] = r'''
=== package.json
{"name": "desk", "dependencies": {"@sveltejs/kit": "2.5.0", "pg": "8.11.3"}}
=== src/hooks.server.ts
import { redirect, error } from '@sveltejs/kit';
import { findMember } from '$lib/member';
export const handle = async ({ event, resolve }) => {
  event.locals.member = await findMember(event.cookies.get('sid'));
  if (event.url.pathname.startsWith('/staff') && !event.locals.member) {
    redirect(303, '/login');
  }
  return resolve(event);
};
=== src/lib/member.ts
import { db } from './db';
export async function findMember(sid) {
  const rows = await db.query('select * from session where sid = $1', [sid]);
  return rows.rows[0];
}
=== src/lib/db.ts
import { Pool } from 'pg';
export const db = new Pool();
=== src/routes/staff/list/+server.ts
import { json } from '@sveltejs/kit';
import { db } from '$lib/db';
export async function GET() { return json(await db.query('select * from staff')); }
=== src/routes/docs/[id]/+server.ts
import { json } from '@sveltejs/kit';
import { db } from '$lib/db';
export async function DELETE({ params }) { return json(await db.query('delete from doc where id = $1', [params.id])); }
'''
WANT["svelte"] = {"GET /staff/list": (R, ""), "DELETE /docs/{id}": (U, "")}

SRC["nuxt"] = r'''
=== package.json
{"name": "desk", "dependencies": {"nuxt": "3.10.0", "jsonwebtoken": "9.0.2", "pg": "8.11.3"}}
=== nuxt.config.ts
export default defineNuxtConfig({});
=== server/middleware/lock.ts
import jwt from 'jsonwebtoken';
export default defineEventHandler((event) => {
  const path = getRequestURL(event).pathname;
  if (!path.startsWith('/api/') || path === '/api/login') return;
  try {
    event.context.member = jwt.verify(getHeader(event, 'x-token') || '', process.env.KEY);
  } catch (e) {
    throw createError({ statusCode: 401 });
  }
});
=== server/utils/db.ts
import { Pool } from 'pg';
export const db = new Pool();
=== server/api/login.post.ts
export default defineEventHandler(async (event) => {
  const form = await readBody(event);
  return db.query('select id from member where name = $1', [form.name]);
});
=== server/api/docs/[id].delete.ts
export default defineEventHandler(async (event) => db.query('delete from doc where id = $1', [getRouterParam(event, 'id')]));
'''
WANT["nuxt"] = {"POST /api/login": (P, ""), "DELETE /api/docs/{id}": (R, "")}

SRC["laravel"] = r'''
=== composer.json
{"require": {"laravel/framework": "^10.0"}}
=== app/Http/Kernel.php
<?php
namespace App\Http;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
class Kernel extends HttpKernel
{
    protected $middleware = [
        \App\Http\Middleware\TrimStrings::class,
    ];
    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
            \App\Http\Middleware\MemberOnly::class,
        ],
        'api' => [
            'throttle:api',
        ],
    ];
}
=== app/Http/Middleware/TrimStrings.php
<?php
namespace App\Http\Middleware;
use Closure;
class TrimStrings
{
    public function handle($request, Closure $next)
    {
        $request->merge(array_map('trim', $request->all()));
        return $next($request);
    }
}
=== app/Http/Middleware/MemberOnly.php
<?php
namespace App\Http\Middleware;
use Closure;
class MemberOnly
{
    protected $except = ['login', 'open/*'];
    public function handle($request, Closure $next)
    {
        foreach ($this->except as $path) {
            if ($request->is($path)) {
                return $next($request);
            }
        }
        if (!$request->session()->has('member_id')) {
            return redirect('/login');
        }
        return $next($request);
    }
}
=== routes/web.php
<?php
use App\Http\Controllers\DocController;
Route::post('/login', [DocController::class, 'login']);
Route::get('/open/{key}', [DocController::class, 'open']);
Route::delete('/docs/{id}', [DocController::class, 'drop']);
=== routes/api.php
<?php
use App\Http\Controllers\HookController;
Route::post('/paid', [HookController::class, 'paid']);
=== app/Http/Controllers/DocController.php
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
class DocController
{
    public function login(Request $request) { return DB::select('select id from member where name = ?', [$request->input('name')]); }
    public function open($key) { return DB::select('select * from doc where k = ?', [$key]); }
    public function drop($id) { return DB::delete('delete from doc where id = ?', [$id]); }
}
=== app/Http/Controllers/HookController.php
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
class HookController
{
    public function paid(Request $request) { return DB::update('update orders set paid = 1 where id = ?', [$request->input('order_id')]); }
}
'''
WANT["laravel"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "DELETE /docs/{id}": (R, ""), "POST /api/paid": (U, "")}

# ------------------------------------------------------------------ Go · PHP · Ruby
SRC["go_std"] = r'''
=== go.mod
module desk
go 1.22
=== main.go
package main

import (
	"database/sql"
	"net/http"
	"strings"

	"desk/guard"
)

var db *sql.DB

func login(w http.ResponseWriter, r *http.Request) {
	db.QueryRow("select id from member where name = $1", r.FormValue("name"))
}

func share(w http.ResponseWriter, r *http.Request) {
	db.QueryRow("select * from doc where key = $1", strings.TrimPrefix(r.URL.Path, "/share/"))
}

func drop(w http.ResponseWriter, r *http.Request) {
	db.Exec("delete from doc where id = $1", r.PathValue("id"))
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", login)
	mux.HandleFunc("GET /share/{key}", share)
	mux.HandleFunc("DELETE /docs/{id}", drop)
	http.ListenAndServe(":8080", guard.Lock(mux))
}
=== guard/guard.go
package guard

import (
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

var open = map[string]bool{"/login": true, "/health": true}

func Lock(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if open[r.URL.Path] || strings.HasPrefix(r.URL.Path, "/share/") {
			next.ServeHTTP(w, r)
			return
		}
		_, err := jwt.Parse(r.Header.Get("X-Token"), func(t *jwt.Token) (any, error) { return []byte(os.Getenv("KEY")), nil })
		if err != nil {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
'''
WANT["go_std"] = {"POST /login": (P, ""), "GET /share/{key}": (P, ""), "DELETE /docs/{id}": (R, "")}

SRC["gin"] = r'''
=== go.mod
module desk
go 1.22
require github.com/gin-gonic/gin v1.9.1
=== main.go
package main

import (
	"database/sql"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var db *sql.DB
var open = []string{"/login", "/share/:key"}

func lock() gin.HandlerFunc {
	return func(c *gin.Context) {
		for _, p := range open {
			if c.FullPath() == p {
				c.Next()
				return
			}
		}
		_, err := jwt.Parse(c.GetHeader("X-Token"), func(t *jwt.Token) (any, error) { return []byte(os.Getenv("KEY")), nil })
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func login(c *gin.Context) { db.QueryRow("select id from member where name = $1", c.PostForm("name")) }
func share(c *gin.Context) { db.QueryRow("select * from doc where key = $1", c.Param("key")) }
func drop(c *gin.Context)  { db.Exec("delete from doc where id = $1", c.Param("id")) }

func main() {
	r := gin.Default()
	r.Use(lock())
	r.POST("/login", login)
	r.GET("/share/:key", share)
	r.DELETE("/docs/:id", drop)
	r.Run()
}
'''
WANT["gin"] = {"POST /login": (P, ""), "GET /share/{key}": (P, ""), "DELETE /docs/{id}": (R, "")}

SRC["php_file"] = r'''
=== login.php
<?php
require 'common.php';
$st = $pdo->prepare('select id from member where name = ?');
$st->execute([$_POST['name']]);
$_SESSION['member_id'] = $st->fetchColumn();
=== drop.php
<?php
require 'common.php';
$st = $pdo->prepare('delete from doc where id = ?');
$st->execute([$_GET['id']]);
=== common.php
<?php
session_start();
$pdo = new PDO(getenv('DSN'));
$open = ['login.php', 'join.php'];
if (!in_array(basename($_SERVER['PHP_SELF']), $open) && empty($_SESSION['member_id'])) {
    header('Location: login.php');
    exit;
}
'''
WANT["php_file"] = {"ANY /login.php": (P, ""), "ANY /drop.php": (R, "")}

SRC["codeigniter"] = r'''
=== composer.json
{"require": {"php": ">=7.4"}}
=== application/config/autoload.php
<?php
$autoload['libraries'] = array('database', 'session');
=== application/core/MY_Controller.php
<?php
class MY_Controller extends CI_Controller
{
    public function __construct()
    {
        parent::__construct();
        $open = array('login', 'join');
        if (!in_array($this->router->fetch_class(), $open) && !$this->session->userdata('member_id')) {
            redirect('login');
        }
    }
}
=== application/controllers/Login.php
<?php
class Login extends MY_Controller
{
    public function index()
    {
        $row = $this->db->query('select id from member where name = ?', array($this->input->post('name')))->row();
        $this->session->set_userdata('member_id', $row->id);
    }
}
=== application/controllers/Docs.php
<?php
class Docs extends MY_Controller
{
    public function drop($id)
    {
        $this->db->query('delete from doc where id = ?', array($id));
    }
}
'''
WANT["codeigniter"] = {"ANY /login/index": (P, ""), "ANY /docs/drop": (R, "")}

SRC["rails"] = r'''
=== Gemfile
gem 'rails', '7.1.0'
=== config/routes.rb
Rails.application.routes.draw do
  get '/docs', to: 'docs#index'
  delete '/docs/:id', to: 'docs#destroy'
  post '/login', to: 'members#login'
end
=== app/controllers/application_controller.rb
class ApplicationController < ActionController::Base
  before_action :check_member

  def check_member
    return if controller_name == 'members' && action_name == 'login'
    redirect_to '/login' unless session[:member_id]
  end
end
=== app/controllers/docs_controller.rb
class DocsController < ApplicationController
  def index
    render json: Doc.where(kind: params[:kind])
  end

  def destroy
    Doc.find(params[:id]).destroy
  end
end
=== app/controllers/members_controller.rb
class MembersController < ApplicationController
  def login
    session[:member_id] = Member.find_by(name: params[:name]).id
  end
end
'''
WANT["rails"] = {"GET /docs": (R, ""), "DELETE /docs/{id}": (R, ""), "POST /login": (P, "")}

# ------------------------------------------------------------------ 자바의 작은 프레임워크
SRC["javalin"] = r'''
=== pom.xml
<project><artifactId>desk</artifactId><dependencies><dependency><groupId>io.javalin</groupId><artifactId>javalin</artifactId><version>5.6.3</version></dependency></dependencies></project>
=== src/main/java/desk/App.java
package desk;
import io.javalin.Javalin;
import io.javalin.http.UnauthorizedResponse;
import static io.javalin.apibuilder.ApiBuilder.*;
public class App {
    public static void main(String[] args) {
        Javalin app = Javalin.create().start(7000);
        DocController docs = new DocController();
        app.before(ctx -> {
            if (ctx.path().equals("/login") || ctx.path().startsWith("/share/")) return;
            if (ctx.sessionAttribute("member") == null) throw new UnauthorizedResponse();
        });
        app.post("/login", docs::login);
        app.routes(() -> {
            path("docs", () -> {
                get(docs::list);
                path("{id}", () -> {
                    delete(docs::drop);
                    get(ctx -> ctx.json(Db.find("select * from doc where id = " + ctx.pathParam("id"))));
                });
            });
            get("/share/{key}", new ShareHandler());
        });
    }
}
=== src/main/java/desk/DocController.java
package desk;
import io.javalin.http.Context;
public class DocController {
    public void login(Context ctx) { ctx.sessionAttribute("member", Db.one("select id from member where name = ?", ctx.formParam("name"))); }
    public void list(Context ctx) { ctx.json(Db.find("select * from doc where kind = '" + ctx.queryParam("kind") + "'")); }
    public void drop(Context ctx) { Db.run("delete from doc where id = " + ctx.pathParam("id")); }
}
=== src/main/java/desk/ShareHandler.java
package desk;
import io.javalin.http.Context;
import io.javalin.http.Handler;
public class ShareHandler implements Handler {
    @Override public void handle(Context ctx) { ctx.json(Db.find("select * from doc where k = '" + ctx.pathParam("key") + "'")); }
}
=== src/main/java/desk/Db.java
package desk;
import java.sql.*;
public class Db {
    static Connection con;
    static Object find(String sql) { try { return con.createStatement().executeQuery(sql); } catch (SQLException e) { throw new RuntimeException(e); } }
    static void run(String sql) { try { con.createStatement().executeUpdate(sql); } catch (SQLException e) { throw new RuntimeException(e); } }
    static Object one(String sql, String v) { try { PreparedStatement st = con.prepareStatement(sql); st.setString(1, v); return st.executeQuery(); } catch (SQLException e) { throw new RuntimeException(e); } }
}
'''
WANT["javalin"] = {"POST /login": (P, ""), "GET /docs": (R, ""), "DELETE /docs/{id}": (R, ""), "GET /docs/{id}": (R, ""), "GET /share/{key}": (P, "")}

# Spark: 필드에 담은 람다 · path() · halt(). /docs 의 before 는 응답만 적고 끝내지 않는다
SRC["sparkjava"] = r'''
=== pom.xml
<project><artifactId>desk</artifactId><dependencies><dependency><groupId>com.sparkjava</groupId><artifactId>spark-core</artifactId><version>2.9.4</version></dependency></dependencies></project>
=== src/main/java/desk/App.java
package desk;
import static spark.Spark.*;
public class App {
    public static void main(String[] args) {
        before("/staff/*", Filters.staffOnly);
        before("/docs/*", (request, response) -> {
            if (request.session().attribute("member") == null) {
                response.status(401);
            }
        });
        get("/docs/:id", DocController.fetchOne);
        path("/staff", () -> {
            get("/list", DocController.staff);
            delete("/docs/:id", (request, response) -> Db.run("delete from doc where id = " + request.params(":id")));
        });
    }
}
=== src/main/java/desk/Filters.java
package desk;
import spark.*;
import static spark.Spark.halt;
public class Filters {
    public static Filter staffOnly = (Request request, Response response) -> {
        if (request.session().attribute("staff") == null) {
            halt(401, "no");
        }
    };
}
=== src/main/java/desk/DocController.java
package desk;
import spark.*;
public class DocController {
    public static Route fetchOne = (Request request, Response response) -> Db.find("select * from doc where id = " + request.params(":id"));
    public static Route staff = (request, response) -> {
        return Db.find("select * from staff where name = '" + request.queryParams("name") + "'");
    };
}
=== src/main/java/desk/Db.java
package desk;
import java.sql.*;
public class Db {
    static Connection con;
    static Object find(String sql) { try { return con.createStatement().executeQuery(sql); } catch (SQLException e) { throw new RuntimeException(e); } }
    static Object run(String sql) { try { return con.createStatement().executeUpdate(sql); } catch (SQLException e) { throw new RuntimeException(e); } }
}
'''
WANT["sparkjava"] = {"GET /staff/list": (R, ""), "DELETE /staff/docs/{id}": (R, ""), "GET /docs/{id}": (U, "never-stops")}

# Flask: 블루프린트에서 앱 전체에 건 것
SRC["flask_app"] = r'''
=== requirements.txt
flask==3.0.0
=== portal/__init__.py
from flask import Flask
from . import gate, desk


def create_app():
    app = Flask(__name__)
    app.register_blueprint(gate.bp)
    app.register_blueprint(desk.bp, url_prefix="/desk")
    return app
=== portal/gate.py
from flask import Blueprint, g, redirect, request, session, url_for
from .db import run
bp = Blueprint("gate", __name__)


@bp.before_app_request
def load_member():
    member_id = session.get("member_id")
    g.member = None if member_id is None else run("select * from member where id = ?", (member_id,))


@bp.before_app_request
def member_only():
    if request.endpoint and request.endpoint.startswith("gate."):
        return None
    if g.member is None:
        return redirect(url_for("gate.login"))


@bp.route("/login", methods=["POST"])
def login():
    session["member_id"] = run("select id from member where name = ?", (request.form["name"],))["id"]
    return "ok"
=== portal/desk.py
from flask import Blueprint
from .db import run
bp = Blueprint("desk", __name__)


@bp.route("/<int:desk_id>", methods=["DELETE"])
def drop(desk_id):
    run("delete from desk where id = ?", (desk_id,))
    return "ok"
=== portal/db.py
import sqlite3


def run(sql, args):
    with sqlite3.connect("desk.db") as con:
        return con.execute(sql, args).fetchone()
'''
WANT["flask_app"] = {"POST /login": (P, ""), "DELETE /desk/<int:desk_id>": (R, "")}
# Sanic
SRC["sanic"] = r'''
=== requirements.txt
sanic==23.12
=== server.py
from sanic import Sanic
from sanic.response import json
from store import run
from tokens import member_of

app = Sanic("Desk")


@app.on_request
async def need_member(request):
    if request.path in ("/login", "/ping"):
        return
    member = member_of(request.headers.get("Authorization"))
    if member is None:
        return json({"error": "login"}, status=401)
    request.ctx.member = member


@app.post("/login")
async def login(request):
    return json(await run("select token from member where name = ?", request.json["name"]))


@app.delete("/desks/<desk_id:int>")
async def drop(request, desk_id):
    await run("delete from desk where id = ?", desk_id)
    return json({"ok": True})
=== tokens.py
import jwt


def member_of(header):
    if not header:
        return None
    try:
        return jwt.decode(header.split()[-1], "k", algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
=== store.py
import aiosqlite


async def run(sql, *args):
    async with aiosqlite.connect("desk.db") as con:
        async with con.execute(sql, args) as cur:
            return await cur.fetchone()
'''
WANT["sanic"] = {"POST /login": (P, ""), "DELETE /desks/<desk_id:int>": (R, "")}
# Falcon: process_request 는 예외를 던져야 막는다
SRC["falcon"] = r'''
=== requirements.txt
falcon==3.1.3
=== desk/app.py
import falcon
from .gate import NeedMember, Trace
from .desks import Desk, Login

app = falcon.App(middleware=[Trace(), NeedMember()])
app.add_route("/login", Login())
app.add_route("/desks/{desk_id}", Desk())
=== desk/gate.py
import falcon
import jwt


class Trace:
    def process_request(self, req, resp):
        req.context.started = 1


class NeedMember:
    open_paths = ("/login",)

    def process_request(self, req, resp):
        if req.path in self.open_paths:
            return
        token = req.get_header("Authorization")
        if token is None:
            raise falcon.HTTPUnauthorized(title="login")
        try:
            req.context.member = jwt.decode(token, "k", algorithms=["HS256"])
        except jwt.PyJWTError:
            raise falcon.HTTPUnauthorized(title="login")
=== desk/desks.py
from .db import run


class Login:
    def on_post(self, req, resp):
        resp.media = run("select token from member where name = ?", (req.media["name"],))


class Desk:
    def on_delete(self, req, resp, desk_id):
        run("delete from desk where id = ?", (desk_id,))
=== desk/db.py
import sqlite3


def run(sql, args):
    with sqlite3.connect("desk.db") as con:
        return con.execute(sql, args).fetchone()
'''
WANT["falcon"] = {"POST /login": (P, ""), "DELETE /desks/{desk_id}": (R, "")}
# Starlette: 앱을 만들 때 준 목록
SRC["starlette_list"] = r'''
=== requirements.txt
starlette==0.37
=== app.py
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, RedirectResponse
from starlette.routing import Route
from db import run

OPEN = {"/login", "/health"}


class NeedMember(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.url.path not in OPEN and "member" not in request.session:
            return RedirectResponse("/login")
        return await call_next(request)


async def login(request):
    form = await request.form()
    request.session["member"] = run("select id from member where name = ?", (form["name"],))
    return JSONResponse({"ok": True})


async def drop(request):
    run("delete from desk where id = ?", (request.path_params["desk_id"],))
    return JSONResponse({"ok": True})


app = Starlette(routes=[
    Route("/login", login, methods=["POST"]),
    Route("/desks/{desk_id}", drop, methods=["DELETE"]),
], middleware=[Middleware(SessionMiddleware, secret_key="k"), Middleware(NeedMember)])
=== db.py
import sqlite3


def run(sql, args):
    with sqlite3.connect("desk.db") as con:
        return con.execute(sql, args).fetchone()
'''
WANT["starlette_list"] = {"POST /login": (P, ""), "DELETE /desks/{desk_id}": (R, "")}
# Django: 함수로 만든 미들웨어, 뷰 이름으로 뺀다
SRC["django_fn"] = r'''
=== requirements.txt
Django==4.2
=== manage.py
import os
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "office.settings")
=== office/settings.py
ROOT_URLCONF = "office.urls"
INSTALLED_APPS = ["django.contrib.auth", "django.contrib.sessions", "desk"]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "office.middleware.member_gate",
]
=== office/middleware.py
from django.shortcuts import redirect
from django.urls import resolve

FREE = ("login", "health")


def member_gate(get_response):
    def middleware(request):
        if not request.user.is_authenticated and resolve(request.path_info).url_name not in FREE:
            return redirect("login")
        return get_response(request)
    return middleware
=== office/urls.py
from django.urls import path
from desk import views
urlpatterns = [
    path("login", views.sign_in, name="login"),
    path("desks/<int:desk_id>/drop", views.drop, name="drop"),
]
=== desk/views.py
from django.http import JsonResponse
from django.contrib.auth import authenticate, login
from .models import Desk


def sign_in(request):
    user = authenticate(request, username=request.POST["name"], password=request.POST["pw"])
    login(request, user)
    return JsonResponse({"ok": True})


def drop(request, desk_id):
    Desk.objects.filter(pk=desk_id).delete()
    return JsonResponse({"ok": True})
=== desk/models.py
from django.db import models


class Desk(models.Model):
    name = models.CharField(max_length=50)
'''
WANT["django_fn"] = {"ANY /login": (P, ""), "ANY /desks/<int:desk_id>/drop": (R, "")}
# Tornado: prepare 에서 돌려보낸다
SRC["tornado"] = r'''
=== requirements.txt
tornado==6.4
=== server.py
import tornado.web
from db import run


class MemberHandler(tornado.web.RequestHandler):
    def get_current_user(self):
        return self.get_secure_cookie("member")

    def prepare(self):
        if not self.current_user:
            self.redirect("/login")


class Login(tornado.web.RequestHandler):
    def post(self):
        self.set_secure_cookie("member", run("select id from member where name = ?", (self.get_argument("name"),)))


class Desk(MemberHandler):
    def delete(self, desk_id):
        run("delete from desk where id = ?", (desk_id,))


def make_app():
    return tornado.web.Application([
        (r"/login", Login),
        (r"/desks/(\d+)", Desk),
    ], cookie_secret="k")
=== db.py
import sqlite3


def run(sql, args):
    with sqlite3.connect("desk.db") as con:
        return con.execute(sql, args).fetchone()
'''
WANT["tornado"] = {"POST /login": (U, ""), "DELETE /desks/{desk_id}": (R, "")}
NEST_MAIN = r'''
=== package.json
{"name": "desk", "dependencies": {"@nestjs/core": "10.0.0", "@nestjs/common": "10.0.0", "express-session": "1.17.0"}}
=== src/desk/desk.controller.ts
import { Controller, Delete, Get, Param, Post, Body } from '@nestjs/common';
import { DeskService } from './desk.service';
@Controller('desks')
export class DeskController {
  constructor(private readonly desks: DeskService) {}
  @Delete(':id')
  remove(@Param('id') id: string) {
    return this.desks.remove(id);
  }
}
@Controller('open')
export class OpenController {
  constructor(private readonly desks: DeskService) {}
  @Get(':key')
  one(@Param('key') key: string) {
    return this.desks.shared(key);
  }
}
=== src/desk/desk.service.ts
import { Injectable } from '@nestjs/common';
@Injectable()
export class DeskService {
  constructor(private readonly db: Database) {}
  remove(id: string) { return this.db.query('delete from desk where id = $1', [id]); }
  shared(key: string) { return this.db.query('select * from desk where share_key = $1', [key]); }
}
=== src/app.module.ts
import { Module } from '@nestjs/common';
import { DeskController, OpenController } from './desk/desk.controller';
import { DeskService } from './desk/desk.service';
@Module({ controllers: [DeskController, OpenController], providers: [DeskService] })
export class AppModule {}
'''
# Nest: main.ts 의 app.use 는 익스프레스 미들웨어다
SRC["nest_use"] = NEST_MAIN + r'''
=== src/main.ts
import { NestFactory } from '@nestjs/core';
import * as session from 'express-session';
import { AppModule } from './app.module';
async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  app.use(session({ secret: process.env.KEY, resave: false, saveUninitialized: false }));
  app.use((req, res, next) => {
    if (req.path.startsWith('/open/')) return next();
    if (!req.session.memberId) return res.status(401).json({ error: 'login' });
    next();
  });
  await app.listen(3000);
}
bootstrap();
'''
WANT["nest_use"] = {"GET /open/:key": (P, ""), "DELETE /desks/:id": (R, "")}
NEXT_LIB = r'''
=== package.json
{"name": "desk", "dependencies": {"next": "14.2.0", "next-auth": "4.24.0", "@clerk/nextjs": "5.0.0"}}
=== app/api/desks/[id]/route.ts
import { db } from '../../../../lib/db';
export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  await db.desk.delete({ where: { id: Number(params.id) } });
  return Response.json({ ok: true });
}
=== app/api/paid/route.ts
import { db } from '../../../lib/db';
export async function POST(req: Request) {
  const body = await req.json();
  await db.order.update({ where: { id: body.order }, data: { paid: true } });
  return Response.json({ ok: true });
}
=== lib/db.ts
import { PrismaClient } from '@prisma/client';
export const db = new PrismaClient();
'''
SRC["next_auth"] = NEXT_LIB + r'''
=== middleware.ts
export { default } from 'next-auth/middleware';
export const config = { matcher: ['/api/desks/:path*'] };
'''
WANT["next_auth"] = {"DELETE /api/desks/{id}": (R, ""), "POST /api/paid": (U, "")}
SRC["next_withauth"] = NEXT_LIB + r'''
=== middleware.ts
import { withAuth } from 'next-auth/middleware';
export default withAuth({ pages: { signIn: '/login' } });
export const config = { matcher: ['/((?!api/paid|_next|login).*)'] };
'''
WANT["next_withauth"] = {"DELETE /api/desks/{id}": (R, ""), "POST /api/paid": (U, "")}
SRC["next_clerk"] = NEXT_LIB + r'''
=== middleware.ts
import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';
const isOpen = createRouteMatcher(['/sign-in(.*)', '/api/paid(.*)']);
export default clerkMiddleware((auth, req) => {
  if (!isOpen(req)) auth().protect();
});
export const config = { matcher: ['/((?!.+\\.[\\w]+$|_next).*)', '/', '/(api|trpc)(.*)'] };
'''
WANT["next_clerk"] = {"DELETE /api/desks/{id}": (R, ""), "POST /api/paid": (P, "")}
SRC["next_clerk_bare"] = NEXT_LIB + r'''
=== middleware.ts
import { clerkMiddleware } from '@clerk/nextjs/server';
export default clerkMiddleware();
export const config = { matcher: ['/(api|trpc)(.*)'] };
'''
WANT["next_clerk_bare"] = {"DELETE /api/desks/{id}": (U, "never-stops"), "POST /api/paid": (U, "never-stops")}
# SvelteKit: sequence 로 이은 것
SRC["svelte_seq"] = r'''
=== package.json
{"name": "desk", "dependencies": {"@sveltejs/kit": "2.5.0"}}
=== src/hooks.server.ts
import { sequence } from '@sveltejs/kit/hooks';
import { redirect } from '@sveltejs/kit';
import { memberOf } from '$lib/server/session';

const load = async ({ event, resolve }) => {
  event.locals.member = await memberOf(event.cookies.get('sid'));
  return resolve(event);
};

const gate = async ({ event, resolve }) => {
  if (event.url.pathname.startsWith('/staff') && !event.locals.member) {
    redirect(303, '/login');
  }
  return resolve(event);
};

export const handle = sequence(load, gate);
=== src/lib/server/session.ts
import { db } from './db';
export async function memberOf(sid) {
  if (!sid) return null;
  return db.session.findUnique({ where: { sid } });
}
=== src/lib/server/db.ts
import { PrismaClient } from '@prisma/client';
export const db = new PrismaClient();
=== src/routes/staff/list/+server.ts
import { json } from '@sveltejs/kit';
import { db } from '$lib/server/db';
export async function GET() {
  return json(await db.staff.findMany());
}
=== src/routes/docs/[id]/+server.ts
import { json } from '@sveltejs/kit';
import { db } from '$lib/server/db';
export async function DELETE({ params }) {
  return json(await db.doc.delete({ where: { id: Number(params.id) } }));
}
'''
WANT["svelte_seq"] = {"GET /staff/list": (R, ""), "DELETE /docs/{id}": (U, "")}
# Hapi: server.auth.default 와 라우트마다 끄는 것
SRC["hapi"] = r'''
=== package.json
{"name": "desk", "dependencies": {"@hapi/hapi": "21.3.0", "@hapi/jwt": "3.2.0"}}
=== server.js
const Hapi = require('@hapi/hapi');
const Jwt = require('@hapi/jwt');
const { run } = require('./db');

const init = async () => {
  const server = Hapi.server({ port: 3000 });
  await server.register(Jwt);
  server.auth.strategy('member', 'jwt', { keys: process.env.KEY, verify: { aud: false, iss: false, sub: false }, validate: (a) => ({ isValid: true, credentials: a.decoded.payload }) });
  server.auth.default('member');
  server.route({ method: 'DELETE', path: '/desks/{id}', handler: (request, h) => run('delete from desk where id = ?', [request.params.id]) });
  server.route({ method: 'POST', path: '/login', options: { auth: false }, handler: (request, h) => run('select token from member where name = ?', [request.payload.name]) });
  server.route({ method: 'DELETE', path: '/notes/{id}', options: { auth: { strategy: 'member', mode: 'try' } }, handler: (request, h) => run('delete from note where id = ?', [request.params.id]) });
  await server.start();
};
init();
=== db.js
const sqlite = require('better-sqlite3')('desk.db');
exports.run = (sql, args) => sqlite.prepare(sql).run(...args);
'''
WANT["hapi"] = {"DELETE /desks/{id}": (R, ""), "POST /login": (P, ""), "DELETE /notes/{id}": (P, "")}
# Koa: koa-jwt 의 unless
SRC["koa_unless"] = r'''
=== package.json
{"name": "desk", "dependencies": {"koa": "2.15.0", "@koa/router": "12.0.0", "koa-jwt": "4.0.4"}}
=== app.js
const Koa = require('koa');
const Router = require('@koa/router');
const jwt = require('koa-jwt');
const { run } = require('./db');

const app = new Koa();
const router = new Router();
app.use(jwt({ secret: process.env.KEY }).unless({ path: [/^\/open/, '/login'] }));
router.post('/login', async (ctx) => { ctx.body = await run('select token from member where name = ?', [ctx.request.body.name]); });
router.get('/open/:key', async (ctx) => { ctx.body = await run('select * from desk where share_key = ?', [ctx.params.key]); });
router.delete('/desks/:id', async (ctx) => { ctx.body = await run('delete from desk where id = ?', [ctx.params.id]); });
app.use(router.routes());
app.listen(3000);
=== db.js
const sqlite = require('better-sqlite3')('desk.db');
exports.run = async (sql, args) => sqlite.prepare(sql).all(...args);
'''
WANT["koa_unless"] = {"POST /login": (P, ""), "GET /open/:key": (P, ""), "DELETE /desks/:id": (R, "")}
# WebFlux: WebFilter 는 빈이면 모든 요청에 걸린다
SRC["webflux"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-webflux:3.2.0' }
=== src/main/java/kr/desk/DeskApplication.java
package kr.desk;
@SpringBootApplication
public class DeskApplication { public static void main(String[] a) { SpringApplication.run(DeskApplication.class, a); } }
=== src/main/java/kr/desk/MemberFilter.java
package kr.desk;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;
@Component
public class MemberFilter implements WebFilter {
  private final Tokens tokens;
  public MemberFilter(Tokens tokens) { this.tokens = tokens; }
  @Override
  public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
    String path = exchange.getRequest().getPath().value();
    if (path.startsWith("/open/") || path.equals("/login")) {
      return chain.filter(exchange);
    }
    String token = exchange.getRequest().getHeaders().getFirst("Authorization");
    if (token == null || !tokens.valid(token)) {
      exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
      return exchange.getResponse().setComplete();
    }
    return chain.filter(exchange);
  }
}
=== src/main/java/kr/desk/Tokens.java
package kr.desk;
import io.jsonwebtoken.*;
@Component
public class Tokens {
  public boolean valid(String token) {
    try { Jwts.parser().setSigningKey("k").parseClaimsJws(token); return true; } catch (JwtException e) { return false; }
  }
}
=== src/main/java/kr/desk/DeskController.java
package kr.desk;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.*;
@RestController
public class DeskController {
  private final DeskRepository desks;
  public DeskController(DeskRepository desks) { this.desks = desks; }
  @PostMapping("/login") public Mono<Member> login(@RequestBody Member m) { return desks.member(m.getName()); }
  @GetMapping("/open/{key}") public Mono<Desk> open(@PathVariable String key) { return desks.shared(key); }
  @DeleteMapping("/desks/{id}") public Mono<Void> drop(@PathVariable Long id) { return desks.deleteById(id); }
}
=== src/main/java/kr/desk/DeskRepository.java
package kr.desk;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
public interface DeskRepository extends ReactiveCrudRepository<Desk, Long> { Mono<Desk> shared(String key); Mono<Member> member(String name); }
'''
WANT["webflux"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "DELETE /desks/{id}": (R, "")}
# ASP.NET: 그 자리에 적은 미들웨어와, 처리 함수를 돌리는 줄보다 뒤에 적은 것
NET_APP = r'''
=== Desk.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
=== Store.cs
using Microsoft.EntityFrameworkCore;
namespace Desk;
public class Store : DbContext { public DbSet<Table> Tables { get; set; } public DbSet<Member> Members { get; set; } }
=== DesksController.cs
using Microsoft.AspNetCore.Mvc;
namespace Desk;
[ApiController]
[Route("desks")]
public class DesksController : ControllerBase
{
    private readonly Store _db;
    public DesksController(Store db) { _db = db; }
    [HttpDelete("{id}")]
    public async Task<IActionResult> Drop(int id)
    {
        _db.Tables.Remove(await _db.Tables.FindAsync(id));
        await _db.SaveChangesAsync();
        return NoContent();
    }
}
[ApiController]
[Route("health")]
public class HealthController : ControllerBase
{
    private readonly Store _db;
    public HealthController(Store db) { _db = db; }
    [HttpGet]
    public IActionResult Get() => Ok(_db.Tables.Count());
}
'''
SRC["aspnet_use"] = NET_APP + r'''
=== Program.cs
using Desk;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<Store>();
builder.Services.AddControllers();
builder.Services.AddSession();
var app = builder.Build();
app.UseSession();
app.Use(async (context, next) =>
{
    if (!context.Request.Path.StartsWithSegments("/health") && context.Session.GetString("member") == null)
    {
        context.Response.StatusCode = 401;
        return;
    }
    await next();
});
app.MapControllers();
app.Run();
'''
WANT["aspnet_use"] = {"GET /health": (P, ""), "DELETE /desks/{id}": (R, "")}
SRC["aspnet_late"] = NET_APP + r'''
=== Program.cs
using Desk;
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddSession();
var app = builder.Build();
app.UseSession();
app.UseRouting();
app.UseEndpoints(endpoints => { endpoints.MapControllers(); });
app.UseMemberGate();
app.Run();
=== MemberGate.cs
namespace Desk;
public class MemberGate
{
    private readonly RequestDelegate _next;
    public MemberGate(RequestDelegate next) { _next = next; }
    public async Task InvokeAsync(HttpContext context)
    {
        if (context.Session.GetString("member") == null) { context.Response.StatusCode = 401; return; }
        await _next(context);
    }
}
public static class MemberGateExtensions
{
    public static IApplicationBuilder UseMemberGate(this IApplicationBuilder app) => app.UseMiddleware<MemberGate>();
}
'''
WANT["aspnet_late"] = {"GET /health": (U, "late-use"), "DELETE /desks/{id}": (U, "late-use")}
# Laravel 11: bootstrap/app.php
SRC["laravel11"] = r'''
=== composer.json
{"require": {"laravel/framework": "^11.0"}}
=== bootstrap/app.php
<?php
use App\Http\Middleware\NeedMember;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;
return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php', api: __DIR__.'/../routes/api.php')
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->web(append: [
            NeedMember::class,
        ]);
    })->create();
=== app/Http/Middleware/NeedMember.php
<?php
namespace App\Http\Middleware;
use Closure;
use Illuminate\Http\Request;
class NeedMember
{
    protected $except = ['login'];
    public function handle(Request $request, Closure $next)
    {
        if (!in_array($request->path(), $this->except) && !$request->session()->has('member')) {
            return redirect('/login');
        }
        return $next($request);
    }
}
=== routes/web.php
<?php
use App\Http\Controllers\DeskController;
use Illuminate\Support\Facades\Route;
Route::post('/login', [DeskController::class, 'login']);
Route::delete('/desks/{id}', [DeskController::class, 'drop']);
=== routes/api.php
<?php
use App\Http\Controllers\DeskController;
use Illuminate\Support\Facades\Route;
Route::delete('/docks/{id}', [DeskController::class, 'dock']);
=== app/Http/Controllers/DeskController.php
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
class DeskController extends Controller
{
    public function login(Request $request) { return DB::table('member')->where('name', $request->input('name'))->first(); }
    public function drop($id) { DB::table('desk')->where('id', $id)->delete(); return response()->noContent(); }
    public function dock($id) { DB::table('dock')->where('id', $id)->delete(); return response()->noContent(); }
}
'''
WANT["laravel11"] = {"POST /login": (P, ""), "DELETE /desks/{id}": (R, ""), "DELETE /api/docks/{id}": (U, "")}
# Echo: JWT 미들웨어의 Skipper
SRC["echo_skip"] = r'''
=== go.mod
module desk
go 1.21
require github.com/labstack/echo/v4 v4.11.0
=== main.go
package main

import (
	"database/sql"
	"net/http"

	echojwt "github.com/labstack/echo-jwt/v4"
	"github.com/labstack/echo/v4"
)

var db *sql.DB

func login(c echo.Context) error {
	row := db.QueryRow("select token from member where name = $1", c.FormValue("name"))
	var token string
	row.Scan(&token)
	return c.String(http.StatusOK, token)
}

func drop(c echo.Context) error {
	db.Exec("delete from desk where id = $1", c.Param("id"))
	return c.NoContent(http.StatusNoContent)
}

func main() {
	e := echo.New()
	e.Use(echojwt.WithConfig(echojwt.Config{
		SigningKey: []byte("k"),
		Skipper: func(c echo.Context) bool {
			return c.Path() == "/login"
		},
	}))
	e.POST("/login", login)
	e.DELETE("/desks/:id", drop)
	e.Start(":8080")
}
'''
WANT["echo_skip"] = {"POST /login": (P, ""), "DELETE /desks/{id}": (R, "")}
# Fiber: 스스로 만든 것이 주소를 본다
SRC["fiber"] = r'''
=== go.mod
module desk
go 1.21
require github.com/gofiber/fiber/v2 v2.50.0
=== main.go
package main

import (
	"database/sql"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/golang-jwt/jwt/v5"
)

var db *sql.DB

func member(c *fiber.Ctx) error {
	if strings.HasPrefix(c.Path(), "/open/") || c.Path() == "/login" {
		return c.Next()
	}
	if _, err := jwt.Parse(c.Get("Authorization"), key); err != nil {
		return c.SendStatus(fiber.StatusUnauthorized)
	}
	return c.Next()
}

func key(t *jwt.Token) (interface{}, error) { return []byte("k"), nil }

func login(c *fiber.Ctx) error {
	row := db.QueryRow("select token from member where name = $1", c.FormValue("name"))
	var token string
	row.Scan(&token)
	return c.SendString(token)
}

func open(c *fiber.Ctx) error {
	row := db.QueryRow("select name from desk where share_key = $1", c.Params("key"))
	var name string
	row.Scan(&name)
	return c.SendString(name)
}

func drop(c *fiber.Ctx) error {
	db.Exec("delete from desk where id = $1", c.Params("id"))
	return c.SendStatus(fiber.StatusNoContent)
}

func main() {
	app := fiber.New()
	app.Use(member)
	app.Post("/login", login)
	app.Get("/open/:key", open)
	app.Delete("/desks/:id", drop)
	app.Listen(":8080")
}
'''
WANT["fiber"] = {"POST /login": (P, ""), "GET /open/{key}": (P, ""), "DELETE /desks/{id}": (R, "")}
# CodeIgniter 3: 훅
SRC["ci3_hook"] = r'''
=== index.php
<?php
define('BASEPATH', 'system/');
require_once BASEPATH . 'core/CodeIgniter.php';
=== application/config/config.php
<?php
$config['enable_hooks'] = TRUE;
=== application/config/hooks.php
<?php
$hook['post_controller_constructor'] = array(
    'class' => 'MemberHook',
    'function' => 'check',
    'filename' => 'MemberHook.php',
    'filepath' => 'hooks'
);
=== application/hooks/MemberHook.php
<?php
class MemberHook {
    public function check() {
        $CI =& get_instance();
        if ($CI->router->fetch_class() == 'login') {
            return;
        }
        if (!$CI->session->userdata('member')) {
            redirect('login');
        }
    }
}
=== application/controllers/Login.php
<?php
class Login extends CI_Controller {
    public function index() {
        $row = $this->db->query('select id from member where name = ?', array($this->input->post('name')))->row();
        $this->session->set_userdata('member', $row->id);
    }
}
=== application/controllers/Desks.php
<?php
class Desks extends CI_Controller {
    public function drop($id) {
        $this->db->query('delete from desk where id = ?', array($id));
    }
}
'''
WANT["ci3_hook"] = {"ANY /login/index": (P, ""), "ANY /desks/drop": (R, "")}

SRC["closed_any"] = r'''
=== package.json
{"name": "desk", "dependencies": {"express": "4.18.0", "express-session": "1.17.0"}}
=== app.js
const express = require('express');
const session = require('express-session');
const { run } = require('./db');
const app = express();
app.use(session({ secret: process.env.KEY }));
app.use((req, res, next) => {
  if (req.path.startsWith('/staff') && !req.session.memberId) return res.redirect('/login');
  next();
});
app.get('/staff/list', (req, res) => { res.json(run('select * from staff')); });
app.get('/:page', (req, res) => { res.json(run('select * from page where name = ?', [req.params.page])); });
app.delete('/:kind/:id', (req, res) => { res.json(run('delete from item where id = ?', [req.params.id])); });
app.listen(3000);
=== db.js
const sqlite = require('better-sqlite3')('desk.db');
exports.run = (sql, args) => sqlite.prepare(sql).all(...(args || []));
'''
WANT["closed_any"] = {"GET /staff/list": (R, ""), "GET /:page": (U, ""), "DELETE /:kind/:id": (U, "")}

# 정해 둔 주소만 확인하는 검사와 변수가 든 주소: 값에 따라 달라 모름이다
SRC["closed_spring"] = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.0' }
=== src/main/java/kr/desk/DeskApplication.java
package kr.desk;
@SpringBootApplication
public class DeskApplication { public static void main(String[] a) { SpringApplication.run(DeskApplication.class, a); } }
=== src/main/java/kr/desk/StaffFilter.java
package kr.desk;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.web.filter.OncePerRequestFilter;
@Component
public class StaffFilter extends OncePerRequestFilter {
  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
    if (req.getRequestURI().startsWith("/staff/") && req.getSession().getAttribute("member") == null) {
      res.sendError(401);
      return;
    }
    chain.doFilter(req, res);
  }
}
=== src/main/java/kr/desk/DeskController.java
package kr.desk;
import org.springframework.web.bind.annotation.*;
@RestController
public class DeskController {
  private final DeskRepository desks;
  public DeskController(DeskRepository desks) { this.desks = desks; }
  @GetMapping("/staff/list") public Object list() { return desks.findAll(); }
  @DeleteMapping("/{kind}/{id}") public void drop(@PathVariable String kind, @PathVariable Long id) { desks.deleteById(id); }
}
=== src/main/java/kr/desk/DeskRepository.java
package kr.desk;
public interface DeskRepository extends JpaRepository<Desk, Long> {}
'''
WANT["closed_spring"] = {"GET /staff/list": (R, ""), "DELETE /{kind}/{id}": (U, "")}


def main() -> int:
    from gate_off_test import judge, write
    from analyzer.common import FAULTS
    td, bad, n = tmpdir.make("ca_exempt_"), [], 0
    only = sys.argv[1:]
    for name, text in SRC.items():
        if only and name not in only:
            continue
        write(td / name, text)
        del FAULTS[:]
        got = judge(td / name, td / ("cache_" + name))
        if only:
            print(name, *(f"\n  {k:34} {v}" for k, v in got.items()), sep="")
        for k, (st, kind) in WANT[name].items():
            n += 1
            have = got.get(k)
            if have is None:
                bad.append(f"{name}: {k} 를 찾지 못함 (찾은 것: {', '.join(got)})")
            elif have[0] != st or (kind not in have[1] if kind else have[1]):
                bad.append(f"{name}: {k} — {st} {kind or '(말 없음)'} 이어야 하는데 {have}")
        if FAULTS:
            bad.append(f"{name}: 분석 중 실패 {FAULTS[:2]}")
    print("\n".join(bad))
    print(f"주소를 보고 빼 주는 검사: 묶음 {len(only or SRC)}개, 주소 {n}개 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
