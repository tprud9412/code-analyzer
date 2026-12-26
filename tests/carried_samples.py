"""요청 객체에 서버가 채워 둔 값과 보낸 값. 표시의 뜻은 marked.py"""
SRC = {
    # 서버가 요청 물건에 채워 둔 칸(로그인한 사람 · 세션 · 로그) 과 보낸 값
    "fr_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());
app.use(require('./auth'));
app.get('/a', (req, res) => { exec('ls ' + req.user.id); // NOT:CMDI js_user
  res.end(); });
app.get('/b', (req, res) => { exec('ls ' + req.session.dir); // NOT:CMDI js_session
  res.end(); });
app.get('/c', (req, res) => { exec('ls ' + res.locals.dir); // NOT:CMDI js_locals
  res.end(); });
app.get('/d', (req, res) => { exec('ls ' + req.app.get('dir')); // NOT:CMDI js_app
  res.end(); });
app.get('/e', (req, res) => { const { user } = req; exec('ls ' + user.home); // NOT:CMDI js_user_pulled
  res.end(); });
app.get('/f', (req, res) => { const { user: { home } } = req; exec('ls ' + home); // NOT:CMDI js_user_pulled_deep
  res.end(); });
app.get('/g', (req, res) => { const uid = req.user && req.user.id; exec('ls ' + uid); // NOT:CMDI js_user_and
  res.end(); });
app.get('/h', (req, res) => { const { dir } = req.query; exec('ls ' + dir); // RUN:CMDI js_query_pulled
  res.end(); });
app.get('/i', (req, res) => { const { query, user } = req; exec('ls ' + query.dir + user.id); // RUN:CMDI js_query_and_user
  res.end(); });
app.get('/j', (req, res) => { exec('ls ' + req.headers['x-dir']); // RUN:CMDI js_header
  res.end(); });
app.get('/k', (req, res) => { run(req); // 아래 함수가 판다
  res.end(); });
function run(q) { exec('ls ' + q.user.id); // NOT:CMDI js_user_handed
  exec('ls ' + q.query.dir); // RUN:CMDI js_query_handed
}
app.get('/l', (req, res) => { show(req.user); res.end(); });
function show(u) { exec('ls ' + u.id); // NOT:CMDI js_user_handed2
}
app.get('/m', (req, res) => { exec('ls ' + req.body.user.dir); // RUN:CMDI js_body_user
  res.end(); });
app.get('/n', (req, res) => { exec('ls ' + req.file.path); // RUN:CMDI js_file
  res.end(); });
app.get('/o', (req, res) => { exec('ls ' + req.user.id + req.params.dir); // RUN:CMDI js_user_and_param
  res.end(); });
app.get('/p', (req, res) => { const q = { ...req.query, user: req.user }; exec('ls ' + q.dir); // RUN:CMDI js_spread
  res.end(); });
app.get('/q', (req, res) => { req.dir = req.query.dir; exec('ls ' + req.dir); // RUN:CMDI js_put_on_req
  res.end(); });
app.get('/r', (req, res) => { exec('ls ' + req.ip); // js_ip
  res.end(); });
app.listen(80);
""",
        "auth.js": 'module.exports = (req, res, next) => { if (!req.session.user) return res.status(401).end(); req.user = req.session.user; next(); };\n',
    },
    "fr_koa": {
        "package.json": '{"dependencies": {"koa": "2", "@koa/router": "12"}}\n',
        "app.js": r"""const Koa = require('koa');
const Router = require('@koa/router');
const { exec } = require('child_process');
const app = new Koa();
const r = new Router();
r.get('/a', async (ctx) => { exec('ls ' + ctx.state.user.id); }); // NOT:CMDI koa_state
r.get('/b', async (ctx) => { exec('ls ' + ctx.session.dir); }); // NOT:CMDI koa_session
r.get('/c', async (ctx) => { exec('ls ' + ctx.query.dir); }); // RUN:CMDI koa_query
r.get('/d', async (ctx) => { exec('ls ' + ctx.request.body.dir); }); // RUN:CMDI koa_body
r.get('/e', async (ctx) => { exec('ls ' + ctx.params.dir); }); // RUN:CMDI koa_params
app.use(r.routes());
app.listen(80);
""",
    },
    "fr_nest": {
        "package.json": '{"dependencies": {"@nestjs/common": "10", "@nestjs/core": "10"}}\n',
        "src/a.controller.ts": r"""import { Controller, Get, Req, Request, Query, UseGuards } from '@nestjs/common';
import { exec } from 'child_process';
import { AuthGuard } from './auth.guard';

@Controller('x')
@UseGuards(AuthGuard)
export class AController {
  @Get('a')
  a(@Req() req) {
    exec('ls ' + req.user.id); // NOT:CMDI nest_user
  }

  @Get('b')
  b(@Request() req, @Query('dir') dir: string) {
    exec('ls ' + dir); // RUN:CMDI nest_query
  }

  @Get('c')
  c(@Req() req) {
    exec('ls ' + req.query.dir); // RUN:CMDI nest_req_query
  }
}
""",
        "src/auth.guard.ts": r"""import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
@Injectable()
export class AuthGuard implements CanActivate {
  canActivate(c: ExecutionContext) { const r = c.switchToHttp().getRequest(); if (!r.session.user) throw new UnauthorizedException(); r.user = r.session.user; return true; }
}
""",
    },
    "fr_fast": {
        "package.json": '{"dependencies": {"fastify": "4"}}\n',
        "app.ts": r"""import Fastify from 'fastify';
import { exec } from 'child_process';
const app = Fastify();
app.get('/a', async (request, reply) => { exec('ls ' + request.user.id); return ''; }); // NOT:CMDI fastify_user
app.get('/b', async (request, reply) => { exec('ls ' + (request.query as any).dir); return ''; }); // RUN:CMDI fastify_query
app.get('/c', async (request, reply) => { exec('ls ' + request.server.dir); return ''; }); // NOT:CMDI fastify_server
app.listen({ port: 80 });
""",
    },
    "fr_dj": {
        "manage.py": '',
        "requirements.txt": 'django\n',
        "shop/urls.py": r"""from django.urls import path
from . import views
urlpatterns = [path('a', views.a), path('b', views.b), path('c', views.c), path('d', views.d), path('e', views.e)]
""",
        "shop/views.py": r"""import os
from django.http import HttpResponse


def a(request):
    os.system("ls " + str(request.user.id))  # NOT:CMDI dj_user
    return HttpResponse("")


def b(request):
    os.system("ls " + request.session["dir"])  # NOT:CMDI dj_session
    return HttpResponse("")


def c(request):
    os.system("ls " + request.GET["dir"])  # RUN:CMDI dj_get
    return HttpResponse("")


def d(request):
    show(request.user)
    return HttpResponse("")


def show(u):
    os.system("ls " + u.home)  # NOT:CMDI dj_user_handed


def e(request):
    show2(request)
    return HttpResponse("")


def show2(rq):
    os.system("ls " + rq.user.home)  # NOT:CMDI dj_req_handed_user
    os.system("ls " + rq.POST["home"])  # RUN:CMDI dj_req_handed_post
""",
    },
    "fr_fl": {
        "requirements.txt": 'flask\n',
        "app.py": r"""import os
from flask import Flask, g, request, session

app = Flask(__name__)


@app.get("/a")
def a():
    os.system("ls " + g.user.home)  # NOT:CMDI fl_g
    return ""


@app.get("/b")
def b():
    os.system("ls " + session["dir"])  # NOT:CMDI fl_session
    return ""


@app.get("/c")
def c():
    os.system("ls " + request.args["dir"])  # RUN:CMDI fl_args
    return ""
""",
    },
    "fr_fa": {
        "requirements.txt": 'fastapi\n',
        "app.py": r"""import os
from fastapi import Depends, FastAPI, Request

app = FastAPI()


def me(request: Request):
    return request.state.user


@app.get("/a")
def a(request: Request):
    os.system("ls " + request.state.user.home)  # NOT:CMDI fa_state
    return ""


@app.get("/b")
def b(user=Depends(me)):
    os.system("ls " + user.home)  # NOT:CMDI fa_dep
    return ""


@app.get("/c")
def c(request: Request):
    os.system("ls " + request.query_params["dir"])  # RUN:CMDI fa_query
    return ""


@app.get("/d")
def d(request: Request):
    os.system("ls " + request.app.dir)  # NOT:CMDI fa_app
    return ""
""",
    },
    "fr_go": {
        "go.mod": r"""module fr

go 1.22

require github.com/gin-gonic/gin v1.9.0
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

func a(c *gin.Context) {
	exec.Command("sh", "-c", "ls "+c.GetString("dir")).Run() // NOT:CMDI gin_get
}

func b(c *gin.Context) {
	u := c.MustGet("user").(*User)
	exec.Command("sh", "-c", "ls "+u.Dir).Run() // NOT:CMDI gin_must
}

func d(c *gin.Context) {
	exec.Command("sh", "-c", "ls "+c.Query("dir")).Run() // RUN:CMDI gin_query
}

func e(w http.ResponseWriter, r *http.Request) {
	u := r.Context().Value("user").(*User)
	exec.Command("sh", "-c", "ls "+u.Dir).Run() // NOT:CMDI go_ctx
}

func f(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", "ls "+r.URL.Query().Get("dir")).Run() // RUN:CMDI go_query
}

type User struct{ Dir string }

func main() {
	g := gin.Default()
	g.GET("/a", a)
	g.GET("/b", b)
	g.GET("/d", d)
	http.HandleFunc("/e", e)
	http.HandleFunc("/f", f)
	g.Run()
}
""",
    },
    "fr_php": {
        "composer.json": '{"require":{"laravel/framework":"^10"}}\n',
        "routes/web.php": r"""<?php
use App\Http\Controllers\AController;
Route::get('/a', [AController::class, 'a']);
Route::get('/b', [AController::class, 'b']);
Route::get('/c', [AController::class, 'c']);
Route::get('/d', [AController::class, 'd']);
Route::get('/e', [AController::class, 'e']);
""",
        "app/Http/Controllers/AController.php": r"""<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AController extends Controller
{
    public function a(Request $request)
    {
        system('ls ' . $request->user()->home); // NOT:CMDI lv_user
    }

    public function b(Request $request)
    {
        system('ls ' . $request->session()->get('dir')); // NOT:CMDI lv_session
    }

    public function c(Request $request)
    {
        system('ls ' . $request->input('dir')); // RUN:CMDI lv_input
    }

    public function d(Request $request)
    {
        system('ls ' . $request->dir); // RUN:CMDI lv_magic
    }

    public function e(Request $request)
    {
        system('ls ' . $request->user()->id . $request->get('dir')); // RUN:CMDI lv_user_and_get
    }
}
""",
    },
    "fr_jv": {
        "pom.xml": '<project><artifactId>frjv</artifactId></project>\n',
        "src/main/java/p/A.java": r"""package p;

import jakarta.servlet.http.*;
import java.security.Principal;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
public class A {
    @GetMapping("/a")
    public void a(Principal principal) throws Exception {
        Runtime.getRuntime().exec("ls " + principal.getName()); // NOT:CMDI jv_principal
    }

    @GetMapping("/b")
    public void b(HttpSession session) throws Exception {
        Runtime.getRuntime().exec("ls " + session.getAttribute("dir")); // NOT:CMDI jv_session
    }

    @GetMapping("/c")
    public void c(HttpServletRequest request) throws Exception {
        Runtime.getRuntime().exec("ls " + request.getAttribute("dir")); // jv_attribute
    }

    @GetMapping("/d")
    public void d(HttpServletRequest request) throws Exception {
        Runtime.getRuntime().exec("ls " + request.getParameter("dir")); // RUN:CMDI jv_parameter
    }

    @GetMapping("/e")
    public void e(Authentication auth, @RequestParam String dir) throws Exception {
        Runtime.getRuntime().exec("ls " + auth.getName() + dir); // RUN:CMDI jv_auth_and_param
    }

    @GetMapping("/f")
    public void f(HttpServletRequest request) throws Exception {
        Runtime.getRuntime().exec("ls " + request.getUserPrincipal().getName()); // NOT:CMDI jv_user_principal
    }

    @GetMapping("/g")
    public void g(HttpServletRequest request) throws Exception {
        Runtime.getRuntime().exec("ls " + request.getSession().getAttribute("dir")); // NOT:CMDI jv_req_session
    }

    @GetMapping("/h")
    public void h(@AuthenticationPrincipal Me me) throws Exception {
        Runtime.getRuntime().exec("ls " + me.getHome()); // NOT:CMDI jv_auth_principal
    }
}
""",
    },
    "fr_cs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "AController.cs": r"""using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Shop;

[ApiController]
[Route("a")]
public class AController : ControllerBase
{
    [HttpGet("a")]
    public IActionResult A()
    {
        Process.Start("ls " + User.Identity.Name); // NOT:CMDI cs_identity
        return Ok();
    }

    [HttpGet("b")]
    public IActionResult B()
    {
        Process.Start("ls " + HttpContext.Items["dir"]); // NOT:CMDI cs_items
        return Ok();
    }

    [HttpGet("c")]
    public IActionResult C()
    {
        Process.Start("ls " + HttpContext.Session.GetString("dir")); // NOT:CMDI cs_session
        return Ok();
    }

    [HttpGet("d")]
    public IActionResult D()
    {
        Process.Start("ls " + Request.Query["dir"]); // RUN:CMDI cs_query
        return Ok();
    }
}
""",
    },
    "fr_rb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r"""Rails.application.routes.draw do
  get '/a', to: 'a#a'
  get '/b', to: 'a#b'
  get '/c', to: 'a#c'
end
""",
        "app/controllers/a_controller.rb": r"""class AController < ApplicationController
  def a
    system("ls #{current_user.home}") # NOT:CMDI rb_user
  end

  def b
    system("ls #{session[:dir]}") # NOT:CMDI rb_session
  end

  def c
    system("ls #{params[:dir]}") # RUN:CMDI rb_params
  end
end
""",
    },
    # 서버가 채운 칸 2: 다른 틀 · JSP · 코틀린 · 닷넷, 그리고 그 칸에 보낸 값을 그대로 담아 두는 곳이 있는 것
    "f2_put": {
        "package.json": '{"dependencies": {"express": "4", "express-session": "1"}}\n',
        "app.js": r"""const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());
app.post('/save', (req, res) => { req.session.dir = req.body.dir; req.session.uid = findUser(req.body.id).id; res.end(); });
app.get('/a', (req, res) => { exec('ls ' + req.session.dir); // RUN:CMDI put_session_dir
  res.end(); });
app.get('/b', (req, res) => { exec('ls ' + req.session.uid); // NOT:CMDI put_session_uid
  res.end(); });
app.get('/c', (req, res) => { const d = req.session.dir; exec('ls ' + d); // RUN:CMDI put_session_local
  res.end(); });
app.listen(80);
""",
    },
    "f2_head": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use((req, res, next) => { req.user = { id: req.headers['x-user-id'] }; next(); });
app.get('/a', (req, res) => { exec('ls ' + req.user.id); // RUN:CMDI user_from_header
  res.end(); });
app.listen(80);
""",
    },
    "f2_jwt": {
        "package.json": '{"dependencies": {"express": "4", "jsonwebtoken": "9"}}\n',
        "app.js": r"""const express = require('express');
const jwt = require('jsonwebtoken');
const { exec } = require('child_process');
const app = express();
app.use((req, res, next) => { req.decoded = jwt.verify(req.headers.authorization, process.env.KEY); res.locals.me = req.decoded; next(); });
app.get('/a', (req, res) => { exec('ls ' + req.decoded.user); // NOT:CMDI jwt_decoded
  res.end(); });
app.get('/b', (req, res) => { exec('ls ' + res.locals.me.name); // NOT:CMDI jwt_locals
  res.end(); });
app.get('/c', ({ user, query }, res) => { exec('ls ' + user.id); // NOT:CMDI pulled_in_param_user
  res.end(); });
app.get('/d', ({ user, query }, res) => { exec('ls ' + query.dir); // RUN:CMDI pulled_in_param_query
  res.end(); });
app.post('/e', ({ body: { user } }, res) => { exec('ls ' + user.dir); // RUN:CMDI pulled_in_param_body_user
  res.end(); });
app.get('/f', (req, res) => { exec('ls ' + req.get('user')); // RUN:CMDI header_named_user
  res.end(); });
app.listen(80);
""",
    },
    "f2_hono": {
        "package.json": '{"dependencies": {"hono": "4"}}\n',
        "app.ts": r"""import { Hono } from 'hono';
import { exec } from 'node:child_process';
const app = new Hono();
app.get('/a', (c) => { exec('ls ' + c.get('user').home); // NOT:CMDI hono_get
  return c.text(''); });
app.get('/b', (c) => { exec('ls ' + c.req.query('dir')); // RUN:CMDI hono_query
  return c.text(''); });
app.get('/c', (c) => { exec('ls ' + c.env.DIR); // NOT:CMDI hono_env
  return c.text(''); });
app.get('/d', (c) => { exec('ls ' + c.var.user.home); // NOT:CMDI hono_var
  return c.text(''); });
export default app;
""",
    },
    "f2_svelte": {
        "package.json": '{"devDependencies": {"@sveltejs/kit": "2"}}\n',
        "svelte.config.js": 'export default {};\n',
        "src/routes/a/+server.ts": r"""import { exec } from 'child_process';
export const GET = async ({ locals, url }) => {
  exec('ls ' + locals.user.home); // NOT:CMDI kit_locals
  exec('ls ' + url.searchParams.get('dir')); // RUN:CMDI kit_url
  return new Response('');
};
""",
    },
    "f2_trpc": {
        "package.json": '{"dependencies": {"@trpc/server": "10", "zod": "3"}}\n',
        "router.ts": r"""import { initTRPC } from '@trpc/server';
import { z } from 'zod';
import { exec } from 'child_process';
const t = initTRPC.create();
export const appRouter = t.router({
  mine: t.procedure.input(z.object({ dir: z.string() })).query(({ ctx, input }) => {
    exec('ls ' + ctx.user.home); // NOT:CMDI trpc_ctx
    exec('ls ' + input.dir); // RUN:CMDI trpc_input
    return 1;
  }),
});
""",
    },
    "f2_gql": {
        "package.json": '{"dependencies": {"apollo-server": "3", "graphql": "16"}}\n',
        "server.js": r"""const { ApolloServer, gql } = require('apollo-server');
const { exec } = require('child_process');
const typeDefs = gql`type Query { a(dir: String): String  b(dir: String): String }`;
const resolvers = {
  Query: {
    a: (parent, args, ctx) => { exec('ls ' + ctx.user.home); return ''; }, // NOT:CMDI gql_ctx
    b: (parent, args, ctx) => { exec('ls ' + args.dir); return ''; }, // RUN:CMDI gql_args
  },
};
new ApolloServer({ typeDefs, resolvers }).listen();
""",
    },
    "f2_nest": {
        "package.json": '{"dependencies": {"@nestjs/common": "10", "@nestjs/core": "10"}}\n',
        "src/user.decorator.ts": r"""import { createParamDecorator, ExecutionContext } from '@nestjs/common';
export const CurrentUser = createParamDecorator((data, ctx: ExecutionContext) => ctx.switchToHttp().getRequest().user);
""",
        "src/a.controller.ts": r"""import { Body, Controller, Get, Post, Session } from '@nestjs/common';
import { exec } from 'child_process';
import { CurrentUser } from './user.decorator';

@Controller('x')
export class AController {
  @Get('a')
  a(@CurrentUser() me) {
    exec('ls ' + me.home); // NOT:CMDI nest_current_user
  }

  @Get('b')
  b(@Session() session) {
    exec('ls ' + session.dir); // NOT:CMDI nest_session
  }

  @Post('c')
  c(@Body() body) {
    exec('ls ' + body.user.dir); // RUN:CMDI nest_body_user
  }
}
""",
    },
    "f2_mcp": {
        "requirements.txt": 'mcp\n',
        "server.py": r"""import os
from mcp.server.fastmcp import Context, FastMCP

mcp = FastMCP("x")


@mcp.tool()
def show(user: str, session: str, ctx: Context) -> str:
    os.system("ls " + user)  # RUN:CMDI mcp_arg_user
    os.system("ls " + session)  # RUN:CMDI mcp_arg_session
    return ""
""",
    },
    "f2_djc": {
        "manage.py": '',
        "requirements.txt": r"""django
djangorestframework
""",
        "shop/urls.py": r"""from django.urls import path
from . import views
urlpatterns = [path('a', views.A.as_view()), path('b', views.B.as_view())]
""",
        "shop/views.py": r"""import os
from django.http import HttpResponse
from django.views import View
from rest_framework.views import APIView
from rest_framework.response import Response


class A(View):
    def get(self, request):
        os.system("ls " + self.request.user.home)  # NOT:CMDI djc_self_user
        os.system("ls " + request.user.home)  # NOT:CMDI djc_user
        os.system("ls " + self.request.GET["dir"])  # RUN:CMDI djc_self_get
        return HttpResponse("")


class B(APIView):
    def post(self, request):
        os.system("ls " + request.auth.key)  # NOT:CMDI drf_auth
        os.system("ls " + request.data["user"])  # RUN:CMDI drf_data_user
        return Response({})
""",
    },
    "f2_fa": {
        "requirements.txt": 'fastapi\n',
        "app.py": r"""import os
from typing import Annotated
from fastapi import Depends, FastAPI, Header, Query, Request

app = FastAPI()


def get_current_user(token: str = Depends(oauth2)):
    return db.find(token)


def get_user(x_user: str = Header()):
    return x_user


def filters(dir: str = Query("")):
    return {"dir": dir}


CurrentUser = Annotated[User, Depends(get_current_user)]


@app.get("/a")
def a(user: CurrentUser):
    os.system("ls " + user.home)  # NOT:CMDI fa_alias
    return ""


@app.get("/b")
def b(user: Annotated[User, Depends(get_current_user)]):
    os.system("ls " + user.home)  # NOT:CMDI fa_annotated
    return ""


@app.get("/c")
def c(user: str = Depends(get_user)):
    os.system("ls " + user)  # RUN:CMDI fa_dep_header
    return ""


@app.get("/d")
def d(f: dict = Depends(filters)):
    os.system("ls " + f["dir"])  # RUN:CMDI fa_dep_query
    return ""


class Order(BaseModel):
    user: str


@app.post("/e")
def e(order: Order):
    os.system("ls " + order.user)  # RUN:CMDI fa_body_user
    return ""
""",
    },
    "f2_go": {
        "go.mod": r"""module f2

go 1.22

require (
	github.com/labstack/echo/v4 v4.11.0
	github.com/gofiber/fiber/v2 v2.50.0
)
""",
        "main.go": r"""package main

import (
	"os/exec"

	"github.com/labstack/echo/v4"
)

func a(c echo.Context) error {
	u := c.Get("user").(*User)
	exec.Command("sh", "-c", "ls "+u.Dir).Run() // NOT:CMDI echo_get
	return nil
}

func b(c echo.Context) error {
	exec.Command("sh", "-c", "ls "+c.QueryParam("dir")).Run() // RUN:CMDI echo_query
	return nil
}

type User struct{ Dir string }

func main() {
	e := echo.New()
	e.GET("/a", a)
	e.GET("/b", b)
	e.Start(":80")
}
""",
        "fib/main.go": r"""package main

import (
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

func a(c *fiber.Ctx) error {
	exec.Command("sh", "-c", "ls "+c.Locals("dir").(string)).Run() // NOT:CMDI fiber_locals
	return nil
}

func b(c *fiber.Ctx) error {
	exec.Command("sh", "-c", "ls "+c.Get("X-Dir")).Run() // RUN:CMDI fiber_header
	return nil
}

func main() {
	app := fiber.New()
	app.Get("/a", a)
	app.Get("/b", b)
	app.Listen(":80")
}
""",
    },
    "f2_goput": {
        "go.mod": r"""module gp

go 1.22

require github.com/gin-gonic/gin v1.9.0
""",
        "main.go": r"""package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

func pick(c *gin.Context) {
	c.Set("dir", c.Query("dir"))
	c.Set("uid", lookup(c.GetHeader("Authorization")))
	c.Next()
}

func a(c *gin.Context) {
	exec.Command("sh", "-c", "ls "+c.GetString("dir")).Run() // RUN:CMDI gin_set_sent
}

func b(c *gin.Context) {
	exec.Command("sh", "-c", "ls "+c.GetString("uid")).Run() // NOT:CMDI gin_set_looked_up
}

func main() {
	g := gin.Default()
	g.Use(pick)
	g.GET("/a", a)
	g.GET("/b", b)
	g.Run()
}
""",
    },
    "f2_php": {
        "composer.json": '{"require":{"laravel/framework":"^10"}}\n',
        "routes/web.php": r"""<?php
use App\Http\Controllers\AController;
Route::get('/a', [AController::class, 'a']);
Route::get('/b', [AController::class, 'b']);
Route::get('/c', [AController::class, 'c']);
Route::get('/d', [AController::class, 'd']);
""",
        "app/Http/Controllers/AController.php": r"""<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AController extends Controller
{
    public function a(Request $request)
    {
        $u = $request->user();
        system('ls ' . $u->home); // NOT:CMDI lv2_user_local
    }

    public function b(Request $request)
    {
        system('ls ' . $request->user); // RUN:CMDI lv2_user_field
    }

    public function c(Request $request)
    {
        $request->session()->put('dir', $request->input('dir'));
    }

    public function d(Request $request)
    {
        system('ls ' . $request->session()->get('dir')); // RUN:CMDI lv2_session_put
    }
}
""",
    },
    "f2_jsp": {
        "pom.xml": '<project><artifactId>f2jsp</artifactId></project>\n',
        "src/main/webapp/WEB-INF/web.xml": '<web-app></web-app>\n',
        "src/main/webapp/a.jsp": r"""<%@ page import="java.sql.*" %>
<% Runtime.getRuntime().exec("ls " + session.getAttribute("loginId")); // NOT:CMDI jsp_session
%>
<% Runtime.getRuntime().exec("ls " + application.getAttribute("dir")); // NOT:CMDI jsp_application
%>
<% Runtime.getRuntime().exec("ls " + request.getParameter("dir")); // RUN:CMDI jsp_parameter
%>
<% Runtime.getRuntime().exec("ls " + session.getAttribute("keyword")); // RUN:CMDI jsp_session_put
%>
""",
        "src/main/webapp/b.jsp": r"""<%
  String keyword = request.getParameter("keyword");
  session.setAttribute("keyword", keyword);
  session.setAttribute("loginId", dao.login(request.getParameter("id"), request.getParameter("pw")));
%>
""",
    },
    "f2_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/p/A.kt": r"""package p

import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpSession
import java.security.Principal
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*

@RestController
class A {
    @GetMapping("/a")
    fun a(principal: Principal) {
        Runtime.getRuntime().exec("ls " + principal.name) // NOT:CMDI kt_principal
    }

    @GetMapping("/b")
    fun b(session: HttpSession) {
        Runtime.getRuntime().exec("ls " + session.getAttribute("dir")) // NOT:CMDI kt_session
    }

    @GetMapping("/c")
    fun c(@AuthenticationPrincipal me: Me) {
        Runtime.getRuntime().exec("ls " + me.home) // NOT:CMDI kt_auth_principal
    }

    @GetMapping("/d")
    fun d(request: HttpServletRequest) {
        Runtime.getRuntime().exec("ls " + request.userPrincipal.name) // NOT:CMDI kt_req_principal
    }

    @GetMapping("/e")
    fun e(@RequestParam dir: String, principal: Principal) {
        Runtime.getRuntime().exec("ls " + dir + principal.name) // RUN:CMDI kt_param
    }
}
""",
    },
    "f2_jv": {
        "pom.xml": '<project><artifactId>f2jv</artifactId></project>\n',
        "src/main/java/p/A.java": r"""package p;

import jakarta.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class A {
    private final Runner runner = new Runner();

    @GetMapping("/a")
    public void a(HttpSession session) throws Exception {
        String dir = (String) session.getAttribute("home");
        runner.run(dir);
    }

    @GetMapping("/b")
    public void b(@SessionAttribute("user") Me me) throws Exception {
        runner.run2(me.getHome());
    }

    @GetMapping("/c")
    public void c(@RequestParam String dir, HttpSession session) throws Exception {
        session.setAttribute("last", dir);
    }

    @GetMapping("/d")
    public void d(HttpSession session) throws Exception {
        runner.run3((String) session.getAttribute("last"));
    }

    @GetMapping("/e")
    public void e(@LoginUser Me me, @RequestBody Form form) throws Exception {
        runner.run4(form.getUser());
    }
}
""",
        "src/main/java/p/Runner.java": r"""package p;

public class Runner {
    public void run(String dir) throws Exception {
        Runtime.getRuntime().exec("ls " + dir); // NOT:CMDI jv2_session_handed
    }

    public void run2(String dir) throws Exception {
        Runtime.getRuntime().exec("ls " + dir); // NOT:CMDI jv2_session_attribute
    }

    public void run3(String dir) throws Exception {
        Runtime.getRuntime().exec("ls " + dir); // RUN:CMDI jv2_session_put
    }

    public void run4(String dir) throws Exception {
        Runtime.getRuntime().exec("ls " + dir); // RUN:CMDI jv2_body_user
    }
}
""",
    },
    "f2_cs": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Program.cs": r"""using System.Diagnostics;
using System.Security.Claims;
var app = WebApplication.CreateBuilder(args).Build();
app.MapGet("/a", (HttpContext ctx) => { Process.Start("ls " + ctx.User.Identity.Name); }); // NOT:CMDI cs2_ctx_user
app.MapGet("/b", (HttpContext ctx) => { Process.Start("ls " + ctx.Items["dir"]); }); // NOT:CMDI cs2_ctx_items
app.MapGet("/c", (HttpContext ctx) => { Process.Start("ls " + ctx.Request.Query["dir"]); }); // RUN:CMDI cs2_ctx_query
app.MapGet("/d", (ClaimsPrincipal me) => { Process.Start("ls " + me.Identity.Name); }); // NOT:CMDI cs2_principal
app.MapGet("/e", (string dir) => { Process.Start("ls " + dir); }); // RUN:CMDI cs2_param
app.Run();
""",
    },
    # 인자 자리에서 풀어 받은 칸: ({ opts }) => opts.cmd
    "pl_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require('express');
const { exec } = require('child_process');
const app = express();
function run({ opts }) { exec('ls ' + opts.cmd); // RUN:CMDI pulled_two
}
function run2({ opts }) { exec('ls ' + opts.cmd); // NOT:CMDI pulled_two_fixed
}
function run3({ opts, note }) { exec('ls ' + opts.cmd); // NOT:CMDI pulled_other_name
}
function run4({ opts: { cmd } }) { exec('ls ' + cmd); // RUN:CMDI pulled_deep
}
function run5({ opts: { cmd }, note }) { exec('ls ' + cmd); // NOT:CMDI pulled_deep_fixed
}
function run6({ opts: o }) { exec('ls ' + o.cmd); // RUN:CMDI pulled_renamed
}
function run7({ opts = {} }) { exec('ls ' + opts.cmd); // RUN:CMDI pulled_default
}
function run8({ a, ...rest }) { exec('ls ' + rest.cmd); // RUN:CMDI pulled_rest
}
function run9([first]) { exec('ls ' + first.cmd); // RUN:CMDI pulled_array
}
app.get('/a', (req, res) => { run({ opts: { cmd: req.query.c } }); res.end(); });
app.get('/b', (req, res) => { run2({ opts: { cmd: 'x' } }); res.end(); });
app.get('/c', (req, res) => { run3({ opts: { cmd: 'x' }, note: req.query.c }); res.end(); });
app.get('/d', (req, res) => { run4({ opts: { cmd: req.query.c } }); res.end(); });
app.get('/e', (req, res) => { run5({ opts: { cmd: 'x' }, note: req.query.c }); res.end(); });
app.get('/f', (req, res) => { run6({ opts: { cmd: req.query.c } }); res.end(); });
app.get('/g', (req, res) => { run7({ opts: { cmd: req.query.c } }); res.end(); });
app.get('/h', (req, res) => { run8({ a: 1, cmd: req.query.c }); res.end(); });
app.get('/i', (req, res) => { run9([{ cmd: req.query.c }]); res.end(); });
app.listen(80);
""",
    },
    # 다른 주소가 세션에 담아 둔 값을 꺼내 쓴다: 보낸 글을 읽거나 풀거나 다듬어 담았으면 보낸 값이고, 찾아 오거나 확인하거나 수로 바꾼 것은 아니다
    "kp_js": {
        "package.json": r"""{"dependencies": {"express": "4", "express-session": "1", "jsonwebtoken": "9"}}
""",
        "app.js": r"""const express = require('express');
const { exec } = require('child_process');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const { Users, db } = require('./db');
const app = express();
app.use(express.json());
function clean(x) { const y = String(x).trim(); return y; }
async function homeOf(name) { const row = await db.get('SELECT home FROM users WHERE name = ?', [name]); return row.home; }
app.post('/in/file_text', login, async (req, res) => { req.session.file_text = req.file.buffer.toString('utf8'); res.end(); });
app.get('/out/file_text', login, (req, res) => { exec('ls ' + req.session.file_text); // RUN:CMDI kj_file_text
  res.end(); });
app.post('/in/uri_decoded', login, async (req, res) => { req.session.uri_decoded = decodeURIComponent(req.query.d); res.end(); });
app.get('/out/uri_decoded', login, (req, res) => { exec('ls ' + req.session.uri_decoded); // RUN:CMDI kj_uri_decoded
  res.end(); });
app.post('/in/base64_decoded', login, async (req, res) => { req.session.base64_decoded = Buffer.from(req.body.d, 'base64').toString(); res.end(); });
app.get('/out/base64_decoded', login, (req, res) => { exec('ls ' + req.session.base64_decoded); // RUN:CMDI kj_base64_decoded
  res.end(); });
app.post('/in/own_clean', login, async (req, res) => { req.session.own_clean = clean(req.body.d); res.end(); });
app.get('/out/own_clean', login, (req, res) => { exec('ls ' + req.session.own_clean); // RUN:CMDI kj_own_clean
  res.end(); });
app.post('/in/sliced', login, async (req, res) => { req.session.sliced = req.body.d.slice(1); res.end(); });
app.get('/out/sliced', login, (req, res) => { exec('ls ' + req.session.sliced); // RUN:CMDI kj_sliced
  res.end(); });
app.post('/in/in_text', login, async (req, res) => { req.session.in_text = `${req.body.d}/x`; res.end(); });
app.get('/out/in_text', login, (req, res) => { exec('ls ' + req.session.in_text); // RUN:CMDI kj_in_text
  res.end(); });
app.post('/in/or_default', login, async (req, res) => { req.session.or_default = req.body.d || 'x'; res.end(); });
app.get('/out/or_default', login, (req, res) => { exec('ls ' + req.session.or_default); // RUN:CMDI kj_or_default
  res.end(); });
app.post('/in/json_field', login, async (req, res) => { req.session.json_field = JSON.parse(req.body.d).x; res.end(); });
app.get('/out/json_field', login, (req, res) => { exec('ls ' + req.session.json_field); // RUN:CMDI kj_json_field
  res.end(); });
app.post('/in/jwt_unchecked', login, async (req, res) => { req.session.jwt_unchecked = jwt.decode(req.body.d).home; res.end(); });
app.get('/out/jwt_unchecked', login, (req, res) => { exec('ls ' + req.session.jwt_unchecked); // RUN:CMDI kj_jwt_unchecked
  res.end(); });
app.post('/in/spaces_replaced', login, async (req, res) => { req.session.spaces_replaced = req.body.d.replace(/\s+/g, ' '); res.end(); });
app.get('/out/spaces_replaced', login, (req, res) => { exec('ls ' + req.session.spaces_replaced); // RUN:CMDI kj_spaces_replaced
  res.end(); });
app.post('/in/split_first', login, async (req, res) => { req.session.split_first = req.body.d.split(',')[0]; res.end(); });
app.get('/out/split_first', login, (req, res) => { exec('ls ' + req.session.split_first); // RUN:CMDI kj_split_first
  res.end(); });
app.post('/in/found_field', login, async (req, res) => { req.session.found_field = (await Users.findOne({ name: req.body.d })).home; res.end(); });
app.get('/out/found_field', login, (req, res) => { exec('ls ' + req.session.found_field); // NOT:CMDI kj_found_field
  res.end(); });
app.post('/in/own_lookup', login, async (req, res) => { req.session.own_lookup = await homeOf(req.body.d); res.end(); });
app.get('/out/own_lookup', login, (req, res) => { exec('ls ' + req.session.own_lookup); // NOT:CMDI kj_own_lookup
  res.end(); });
app.post('/in/hashed', login, async (req, res) => { req.session.hashed = crypto.createHash('sha256').update(req.body.d).digest('hex'); res.end(); });
app.get('/out/hashed', login, (req, res) => { exec('ls ' + req.session.hashed); // NOT:CMDI kj_hashed
  res.end(); });
app.post('/in/jwt_checked', login, async (req, res) => { req.session.jwt_checked = jwt.verify(req.body.d, process.env.KEY).home; res.end(); });
app.get('/out/jwt_checked', login, (req, res) => { exec('ls ' + req.session.jwt_checked); // NOT:CMDI kj_jwt_checked
  res.end(); });
app.post('/in/number', login, async (req, res) => { req.session.number = parseInt(req.body.d, 10); res.end(); });
app.get('/out/number', login, (req, res) => { exec('ls ' + req.session.number); // NOT:CMDI kj_number
  res.end(); });
app.post('/in/yes_no', login, async (req, res) => { req.session.yes_no = Boolean(req.body.d); res.end(); });
app.get('/out/yes_no', login, (req, res) => { exec('ls ' + req.session.yes_no); // NOT:CMDI kj_yes_no
  res.end(); });
app.post('/in/letters_only', login, async (req, res) => { req.session.letters_only = req.body.d.replace(/[^a-z0-9]/gi, ''); res.end(); });
app.get('/out/letters_only', login, (req, res) => { exec('ls ' + req.session.letters_only); // NOT:CMDI kj_letters_only
  res.end(); });
app.post('/in/random', login, async (req, res) => { req.session.random = crypto.randomUUID(); res.end(); });
app.get('/out/random', login, (req, res) => { exec('ls ' + req.session.random); // NOT:CMDI kj_random
  res.end(); });
app.listen(80);
""",
    },
    "kp_py": {
        "requirements.txt": r"""flask
pyjwt
""",
        "app.py": r"""import base64, hashlib, json, os, secrets
from urllib.parse import unquote
import jwt
from flask import Flask, request, session
from models import User, db
app = Flask(__name__)

def clean(x):
    y = str(x).strip()
    return y

def home_of(name):
    row = db.execute("SELECT home FROM users WHERE name = ?", (name,)).fetchone()
    return row[0]

@app.post("/in/file_text")
def in_file_text():
    session["file_text"] = request.files["f"].read().decode()
    return "ok"

@app.get("/out/file_text")
def out_file_text():
    os.system("ls " + session["file_text"])  # RUN:CMDI kp_file_text
    return "ok"

@app.post("/in/unquoted")
def in_unquoted():
    session["unquoted"] = unquote(request.args["d"])
    return "ok"

@app.get("/out/unquoted")
def out_unquoted():
    os.system("ls " + session["unquoted"])  # RUN:CMDI kp_unquoted
    return "ok"

@app.post("/in/base64_decoded")
def in_base64_decoded():
    session["base64_decoded"] = base64.b64decode(request.form["d"]).decode()
    return "ok"

@app.get("/out/base64_decoded")
def out_base64_decoded():
    os.system("ls " + session["base64_decoded"])  # RUN:CMDI kp_base64_decoded
    return "ok"

@app.post("/in/own_clean")
def in_own_clean():
    session["own_clean"] = clean(request.form["d"])
    return "ok"

@app.get("/out/own_clean")
def out_own_clean():
    os.system("ls " + session["own_clean"])  # RUN:CMDI kp_own_clean
    return "ok"

@app.post("/in/sliced")
def in_sliced():
    session["sliced"] = request.form["d"][1:]
    return "ok"

@app.get("/out/sliced")
def out_sliced():
    os.system("ls " + session["sliced"])  # RUN:CMDI kp_sliced
    return "ok"

@app.post("/in/f_string")
def in_f_string():
    session["f_string"] = f"/x/{request.form['d']}"
    return "ok"

@app.get("/out/f_string")
def out_f_string():
    os.system("ls " + session["f_string"])  # RUN:CMDI kp_f_string
    return "ok"

@app.post("/in/percent")
def in_percent():
    session["percent"] = "/x/%s" % request.form["d"]
    return "ok"

@app.get("/out/percent")
def out_percent():
    os.system("ls " + session["percent"])  # RUN:CMDI kp_percent
    return "ok"

@app.post("/in/formatted")
def in_formatted():
    session["formatted"] = "/x/{}".format(request.form["d"])
    return "ok"

@app.get("/out/formatted")
def out_formatted():
    os.system("ls " + session["formatted"])  # RUN:CMDI kp_formatted
    return "ok"

@app.post("/in/json_field")
def in_json_field():
    session["json_field"] = json.loads(request.form["d"])["x"]
    return "ok"

@app.get("/out/json_field")
def out_json_field():
    os.system("ls " + session["json_field"])  # RUN:CMDI kp_json_field
    return "ok"

@app.post("/in/got")
def in_got():
    session["got"] = request.form.get("d", "").strip()
    return "ok"

@app.get("/out/got")
def out_got():
    os.system("ls " + session["got"])  # RUN:CMDI kp_got
    return "ok"

@app.post("/in/found_field")
def in_found_field():
    session["found_field"] = User.query.filter_by(name=request.form["d"]).first().home
    return "ok"

@app.get("/out/found_field")
def out_found_field():
    os.system("ls " + session["found_field"])  # NOT:CMDI kp_found_field
    return "ok"

@app.post("/in/own_lookup")
def in_own_lookup():
    session["own_lookup"] = home_of(request.form["d"])
    return "ok"

@app.get("/out/own_lookup")
def out_own_lookup():
    os.system("ls " + session["own_lookup"])  # NOT:CMDI kp_own_lookup
    return "ok"

@app.post("/in/number")
def in_number():
    session["number"] = int(request.form["d"])
    return "ok"

@app.get("/out/number")
def out_number():
    os.system("ls " + session["number"])  # NOT:CMDI kp_number
    return "ok"

@app.post("/in/jwt_checked")
def in_jwt_checked():
    session["jwt_checked"] = jwt.decode(request.form["d"], app.secret_key, algorithms=["HS256"])["home"]
    return "ok"

@app.get("/out/jwt_checked")
def out_jwt_checked():
    os.system("ls " + session["jwt_checked"])  # NOT:CMDI kp_jwt_checked
    return "ok"

@app.post("/in/hashed")
def in_hashed():
    session["hashed"] = hashlib.sha256(request.form["d"].encode()).hexdigest()
    return "ok"

@app.get("/out/hashed")
def out_hashed():
    os.system("ls " + session["hashed"])  # NOT:CMDI kp_hashed
    return "ok"

@app.post("/in/random")
def in_random():
    session["random"] = secrets.token_hex(16)
    return "ok"

@app.get("/out/random")
def out_random():
    os.system("ls " + session["random"])  # NOT:CMDI kp_random
    return "ok"
""",
    },
    "kp_java": {
        "src/main/java/a/In.java": r"""package a;
import java.io.*;
import java.net.URLDecoder;
import java.util.*;
import javax.servlet.http.*;
import org.apache.commons.io.IOUtils;
import org.apache.commons.codec.digest.DigestUtils;
public class In extends HttpServlet {
  private Users users;
  protected void doPost(HttpServletRequest req, HttpServletResponse res) throws IOException {
    HttpSession s = req.getSession();
    s.setAttribute("part_read_by_helper", Util.read(req.getPart("f").getInputStream()));
    s.setAttribute("part_bytes", new String(req.getPart("f").getInputStream().readAllBytes(), "UTF-8"));
    s.setAttribute("reader_lib", IOUtils.toString(req.getReader()));
    s.setAttribute("url_decoded", URLDecoder.decode(req.getParameter("d"), "UTF-8"));
    s.setAttribute("base64_decoded", new String(Base64.getDecoder().decode(req.getParameter("d"))));
    s.setAttribute("own_clean", Util.clean(req.getParameter("d")));
    s.setAttribute("cut", req.getParameter("d").substring(1));
    s.setAttribute("joined", "/home/" + req.getParameter("d"));
    s.setAttribute("formatted", String.format("/home/%s", req.getParameter("d")));
    s.setAttribute("found_field", users.findByName(req.getParameter("d")).getHome());
    s.setAttribute("own_lookup", Util.homeOf(req.getParameter("d")));
    s.setAttribute("number", Integer.parseInt(req.getParameter("d")));
    s.setAttribute("yes_no", req.getParameter("d") != null);
    s.setAttribute("hashed", DigestUtils.sha256Hex(req.getParameter("d")));
    s.setAttribute("random", UUID.randomUUID().toString());
  }
}
""",
        "src/main/java/a/Out.java": r"""package a;
import java.io.*;
import javax.servlet.http.*;
public class Out extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws IOException {
    HttpSession s = req.getSession();
    Runtime.getRuntime().exec("ls " + s.getAttribute("part_read_by_helper")); // RUN:CMDI kv_part_read_by_helper
    Runtime.getRuntime().exec("ls " + s.getAttribute("part_bytes")); // RUN:CMDI kv_part_bytes
    Runtime.getRuntime().exec("ls " + s.getAttribute("reader_lib")); // RUN:CMDI kv_reader_lib
    Runtime.getRuntime().exec("ls " + s.getAttribute("url_decoded")); // RUN:CMDI kv_url_decoded
    Runtime.getRuntime().exec("ls " + s.getAttribute("base64_decoded")); // RUN:CMDI kv_base64_decoded
    Runtime.getRuntime().exec("ls " + s.getAttribute("own_clean")); // RUN:CMDI kv_own_clean
    Runtime.getRuntime().exec("ls " + s.getAttribute("cut")); // RUN:CMDI kv_cut
    Runtime.getRuntime().exec("ls " + s.getAttribute("joined")); // RUN:CMDI kv_joined
    Runtime.getRuntime().exec("ls " + s.getAttribute("formatted")); // RUN:CMDI kv_formatted
    Runtime.getRuntime().exec("ls " + s.getAttribute("found_field")); // NOT:CMDI kv_found_field
    Runtime.getRuntime().exec("ls " + s.getAttribute("own_lookup")); // NOT:CMDI kv_own_lookup
    Runtime.getRuntime().exec("ls " + s.getAttribute("number")); // NOT:CMDI kv_number
    Runtime.getRuntime().exec("ls " + s.getAttribute("yes_no")); // NOT:CMDI kv_yes_no
    Runtime.getRuntime().exec("ls " + s.getAttribute("hashed")); // NOT:CMDI kv_hashed
    Runtime.getRuntime().exec("ls " + s.getAttribute("random")); // NOT:CMDI kv_random
  }
}
""",
        "src/main/java/a/Util.java": r"""package a;
import java.io.*;
import java.sql.*;
public class Util {
  private static Connection con;
  public static String read(InputStream in) throws IOException {
    String all = "";
    BufferedReader r = new BufferedReader(new InputStreamReader(in, "UTF-8"));
    StringBuilder sb = new StringBuilder();
    String line = r.readLine();
    while (line != null) { sb.append(line); line = r.readLine(); }
    all = sb.toString();
    return all;
  }
  public static String clean(String x) { String y = x.trim(); return y; }
  public static String homeOf(String name) throws SQLException {
    PreparedStatement p = con.prepareStatement("SELECT home FROM users WHERE name = ?");
    p.setString(1, name);
    ResultSet rs = p.executeQuery();
    rs.next();
    return rs.getString("home");
  }
}
""",
        "src/main/webapp/WEB-INF/web.xml": r"""<web-app>
<servlet><servlet-name>In</servlet-name><servlet-class>a.In</servlet-class></servlet><servlet-mapping><servlet-name>In</servlet-name><url-pattern>/in</url-pattern></servlet-mapping>
<servlet><servlet-name>Out</servlet-name><servlet-class>a.Out</servlet-class></servlet><servlet-mapping><servlet-name>Out</servlet-name><url-pattern>/out</url-pattern></servlet-mapping>
</web-app>
""",
    },
    "kp_cs": {
        "App.csproj": r"""<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        "KeepController.cs": r"""using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Net;
[ApiController]
[Route("k")]
public class KeepController : ControllerBase {
  private readonly Db _db;
  public KeepController(Db db) { _db = db; }
  static string Clean(string x) { var y = x.Trim(); return y; }
  string HomeOf(string name) { var row = _db.Users.First(u => u.Name == name); return row.Home; }
  [HttpPost("in/upload_text")] public IActionResult Inupload_text(string d, IFormFile file) { HttpContext.Session.SetString("upload_text", new StreamReader(file.OpenReadStream()).ReadToEnd()); return Ok(); }
  [HttpGet("out/upload_text")] public IActionResult Outupload_text() {
    Process.Start("ls", HttpContext.Session.GetString("upload_text")); // RUN:CMDI kc_upload_text
    return Ok(); }
  [HttpPost("in/url_decoded")] public IActionResult Inurl_decoded(string d, IFormFile file) { HttpContext.Session.SetString("url_decoded", WebUtility.UrlDecode(d)); return Ok(); }
  [HttpGet("out/url_decoded")] public IActionResult Outurl_decoded() {
    Process.Start("ls", HttpContext.Session.GetString("url_decoded")); // RUN:CMDI kc_url_decoded
    return Ok(); }
  [HttpPost("in/own_clean")] public IActionResult Inown_clean(string d, IFormFile file) { HttpContext.Session.SetString("own_clean", Clean(d)); return Ok(); }
  [HttpGet("out/own_clean")] public IActionResult Outown_clean() {
    Process.Start("ls", HttpContext.Session.GetString("own_clean")); // RUN:CMDI kc_own_clean
    return Ok(); }
  [HttpPost("in/in_text")] public IActionResult Inin_text(string d, IFormFile file) { HttpContext.Session.SetString("in_text", $"/home/{d}"); return Ok(); }
  [HttpGet("out/in_text")] public IActionResult Outin_text() {
    Process.Start("ls", HttpContext.Session.GetString("in_text")); // RUN:CMDI kc_in_text
    return Ok(); }
  [HttpPost("in/cut")] public IActionResult Incut(string d, IFormFile file) { HttpContext.Session.SetString("cut", d.Substring(1)); return Ok(); }
  [HttpGet("out/cut")] public IActionResult Outcut() {
    Process.Start("ls", HttpContext.Session.GetString("cut")); // RUN:CMDI kc_cut
    return Ok(); }
  [HttpPost("in/found_field")] public IActionResult Infound_field(string d, IFormFile file) { HttpContext.Session.SetString("found_field", _db.Users.First(u => u.Name == d).Home); return Ok(); }
  [HttpGet("out/found_field")] public IActionResult Outfound_field() {
    Process.Start("ls", HttpContext.Session.GetString("found_field")); // NOT:CMDI kc_found_field
    return Ok(); }
  [HttpPost("in/own_lookup")] public IActionResult Inown_lookup(string d, IFormFile file) { HttpContext.Session.SetString("own_lookup", HomeOf(d)); return Ok(); }
  [HttpGet("out/own_lookup")] public IActionResult Outown_lookup() {
    Process.Start("ls", HttpContext.Session.GetString("own_lookup")); // NOT:CMDI kc_own_lookup
    return Ok(); }
  [HttpPost("in/random")] public IActionResult Inrandom(string d, IFormFile file) { HttpContext.Session.SetString("random", Guid.NewGuid().ToString()); return Ok(); }
  [HttpGet("out/random")] public IActionResult Outrandom() {
    Process.Start("ls", HttpContext.Session.GetString("random")); // NOT:CMDI kc_random
    return Ok(); }
}
""",
    },
}
# 아직 못 잇는다: 플라스크의 session 과 닷넷의 HttpContext.Session 은 인자로 오지 않아, 꺼내 쓰는 쪽에서 출처가 끊긴다
KNOWN = {("kp_py", "kp_file_text"), ("kp_py", "kp_unquoted"), ("kp_py", "kp_base64_decoded"), ("kp_py", "kp_own_clean"), ("kp_py", "kp_sliced"), ("kp_py", "kp_f_string"), ("kp_py", "kp_percent"), ("kp_py", "kp_formatted"), ("kp_py", "kp_json_field"), ("kp_py", "kp_got"), ("kp_cs", "kc_upload_text"), ("kp_cs", "kc_url_decoded"), ("kp_cs", "kc_own_clean"), ("kp_cs", "kc_in_text"), ("kp_cs", "kc_cut")}
