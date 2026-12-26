"""틀이 부르는 함수(미들웨어 · 필터 · 가드 · before_action · 데코레이터 · Depends · 검증기 · 오류 처리기) 안의 취약점이 어느 주소에서 도는지 아는가 (analyzer/code/before.py).

  이런 함수를 부르는 줄은 저장소에 없다. 잇지 못하면 '호출자 없음' 으로 맨 뒤에 밀린다. 표본은 이 시험을 위해 지어낸 작은 저장소들이다.
  위험한 줄 끝의 `! GET /a/:id [PUBLIC] @ app.js:4` 는 그 줄이 도는 주소 · 로그인이 필요한가 · 걸어 둔 자리다. `! -` 는 어디에도 걸지 않아 돌지 않는 것이다.

  python tests/before_test.py
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")

SRC = {
    "cbv": {
        "requirements.txt": """django==5.0
djangorestframework==3.15
""",
        "shop/models.py": """from django.db import models
class Boat(models.Model):
    name = models.CharField(max_length=10)
""",
        "shop/settings.py": """ROOT_URLCONF = "shop.urls"
""",
        "shop/urls.py": """from django.urls import path
from . import views
urlpatterns = [path("boats/", views.BoatList.as_view()), path("boats/new/", views.BoatCreate.as_view()), path("api/boats/", views.BoatApi.as_view())]
""",
        "shop/views.py": """import os
from django.views.generic import ListView, CreateView
from rest_framework import generics, permissions
from .models import Boat


class BoatList(ListView):
    model = Boat

    def get_queryset(self):
        return Boat.objects.raw("SELECT * FROM boat WHERE name = '" + self.request.GET["q"] + "'")  #! ANY /boats


class BoatCreate(CreateView):
    model = Boat

    def form_valid(self, form):
        os.system("logger " + form.cleaned_data["name"])  #! ANY /boats/new
        return super().form_valid(form)


class OwnerOnly(permissions.BasePermission):
    def has_permission(self, request, view):
        os.system("logger2 " + request.query_params["t"])  #! GET /api/boats @ views.py:22
        return True


class BoatApi(generics.ListCreateAPIView):
    permission_classes = [OwnerOnly]

    def perform_create(self, serializer):
        os.system("logger3 " + self.request.data["name"])  #! POST /api/boats
""",
    },
    "django": {
        "requirements.txt": """django==5.0
""",
        "shop/middleware.py": """import os


class Trace:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        os.system("logger " + request.GET.get("ref", ""))  #! ANY /boats/<int:pk> @ settings.py:1
        return self.get_response(request)


def trace_fn(get_response):
    def middleware(request):
        os.system("logger2 " + request.GET.get("ref", ""))  #! ANY /boats/<int:pk> @ settings.py:1
        return get_response(request)
    return middleware
""",
        "shop/settings.py": """MIDDLEWARE = ["shop.middleware.Trace", "shop.middleware.trace_fn"]
ROOT_URLCONF = "shop.urls"
""",
        "shop/urls.py": """from django.urls import path
from . import views
urlpatterns = [path("boats/<int:pk>/", views.boat)]
""",
        "shop/views.py": """import os
from functools import wraps
from django.http import JsonResponse


def logged(fn):
    @wraps(fn)
    def inner(request, *a, **k):
        os.system("logger3 " + request.GET.get("ref", ""))  #! ANY /boats/<int:pk> @ views.py:14
        return fn(request, *a, **k)
    return inner


@logged
def boat(request, pk):
    return JsonResponse({"pk": pk})
""",
    },
    "drf": {
        "requirements.txt": """django==5.0
djangorestframework==3.15
""",
        "shop/backends.py": """from django.contrib.auth.backends import BaseBackend
from django.db import connection


class Members(BaseBackend):
    def authenticate(self, request, username=None, password=None):
        with connection.cursor() as cur:
            cur.execute("SELECT * FROM members WHERE name = '" + username + "'")  #! ANY /login @ backends.py:5
            return cur.fetchone()
""",
        "shop/serializers.py": """import os
from rest_framework import serializers


class BoatSerializer(serializers.Serializer):
    name = serializers.CharField()

    def validate_name(self, value):
        os.system("logger " + value)  #! POST /api/boats @ serializers.py:5
        return value


class OldSerializer(serializers.Serializer):
    name = serializers.CharField()

    def validate_name(self, value):
        os.system("logger2 " + value)  #! -
        return value
""",
        "shop/settings.py": """ROOT_URLCONF = "shop.urls"
AUTHENTICATION_BACKENDS = ["shop.backends.Members"]
""",
        "shop/urls.py": """from django.urls import path
from . import views
urlpatterns = [path("api/boats/", views.BoatApi.as_view()), path("api/crew/", views.CrewApi.as_view()), path("login/", views.login_page)]
""",
        "shop/views.py": """import os
from django.http import HttpResponse
from rest_framework import generics
from .models import Crew
from .serializers import BoatSerializer


class BoatApi(generics.CreateAPIView):
    serializer_class = BoatSerializer


def login_page(request):
    return HttpResponse("login")


class CrewApi(generics.ListCreateAPIView):
    queryset = Crew.objects.all()

    def perform_create(self, serializer):
        os.system("logger3 " + serializer.validated_data["name"])  #! POST /api/crew
        serializer.save()

    def filter_queryset(self, queryset):
        os.system("logger4 " + queryset.model.__name__)
        return queryset
""",
    },
    "express2": {
        "app.js": """const express = require('express');
const { exec } = require('child_process');
const app = express();
app.param('id', (req, res, next, id) => {
  exec('logger ' + id);  //! GET /a/:id @ app.js:4
  next();
});
app.get('/a/:id', (req, res) => res.send('a'));
app.use((err, req, res, next) => {
  exec('logger2 ' + req.query.ref);  //! GET /a/:id @ app.js:9
  res.status(500).end();
});
app.use(tail);
function tail(req, res) {
  exec('logger3 ' + req.path);  //! GET /a/:id @ app.js:13
}
app.listen(3000);
function unused(req, res, next) {
  exec('logger4 ' + req.query.ref);  //! -
  next();
}
""",
        "package.json": """{"name":"express2","dependencies":{"express":"4"}}
""",
    },
    "fastapi": {
        "main.py": """import os
from fastapi import Depends, FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware

app = FastAPI()


@app.middleware("http")
async def trace(request: Request, call_next):
    os.system("logger " + request.query_params.get("ref", ""))  #! GET /boats/{pk} @ main.py:9
    return await call_next(request)


class Every(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        os.system("logger2 " + request.query_params.get("ref", ""))  #! GET /boats/{pk} @ main.py:20
        return await call_next(request)


app.add_middleware(Every)


def load(request: Request, ref: str = ""):
    os.system("logger3 " + ref)  #! GET /boats/{pk} @ main.py:29
    return ref


@app.get("/boats/{pk}")
def boat(pk: int, r=Depends(load)):
    return pk
""",
        "requirements.txt": """fastapi==0.110
""",
    },
    "fastify": {
        "app.js": """const fastify = require('fastify')();
const { exec } = require('child_process');
fastify.addHook('onRequest', async (req, reply) => {
  exec('logger ' + req.query.ref);  //! GET /a @ app.js:3
});
fastify.setErrorHandler((err, req, reply) => {
  exec('logger2 ' + req.query.ref);  //! GET /a @ app.js:6
});
fastify.get('/a', { preHandler: check }, async (req) => 'a');
async function check(req, reply) {
  exec('logger3 ' + req.query.ref);  //! GET /a @ app.js:9
}
fastify.listen({ port: 3000 });
""",
        "package.json": """{"name":"fastify","dependencies":{"fastify":"4"}}
""",
    },
    "flask": {
        "app.py": """import os
from flask import Flask, render_template_string, request
app = Flask(__name__)


@app.route("/a")
def a():
    return "a"


@app.errorhandler(404)
def missing(e):
    return render_template_string("<p>" + request.url + "</p>"), 404


@app.after_request
def after(resp):
    os.system("logger " + request.args.get("ref", ""))  #! ANY /a @ app.py:16
    return resp


@app.context_processor
def ctx():
    os.system("logger2 " + request.args.get("ref", ""))  #! ANY /a @ app.py:22
    return {}
""",
        "requirements.txt": """flask==3.0
""",
    },
    "gin": {
        "go.mod": """module gin

go 1.21

require github.com/go-chi/chi/v5 v5.0.0
""",
        "main.go": """package main

import (
	"net/http"
	"os/exec"

	"github.com/go-chi/chi/v5"
)

func trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exec.Command("sh", "-c", "logger "+r.URL.Query().Get("ref")).Run()  //! GET /a/{id} @ main.go:32
		next.ServeHTTP(w, r)
	})
}

type Gate struct{}

func (g *Gate) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		exec.Command("sh", "-c", "logger2 "+r.URL.Query().Get("ref")).Run()  //! GET /a/{id} @ main.go:32
		next.ServeHTTP(w, r)
	})
}

func show(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }

func main() {
	g := &Gate{}
	r := chi.NewRouter()
	r.Use(trace)
	r.With(g.Wrap).Get("/a/{id}", show)
	http.ListenAndServe(":80", r)
}
""",
    },
    "koa": {
        "app.js": """const Koa = require('koa');
const Router = require('@koa/router');
const { exec } = require('child_process');
const app = new Koa();
const router = new Router();
app.use(async (ctx, next) => {
  exec('logger ' + ctx.query.ref);  //! GET /boats/:id @ app.js:6
  await next();
});
router.get('/boats/:id', async (ctx) => { ctx.body = ctx.params.id; });
app.use(router.routes());
app.listen(3000);
""",
        "package.json": """{"name":"koa","dependencies":{"koa":"2","@koa/router":"12"}}
""",
    },
    "lara2": {
        "app/Http/Controllers/BoatController.php": r"""<?php
namespace App\Http\Controllers;
use App\Http\Requests\StoreBoat;
class BoatController extends Controller {
    public function __construct() {
        exec("logger " . request('ref'));  //! POST /boats @ BoatController.php:4
    }
    public function store(StoreBoat $request) { return 1; }
}
""",
        "app/Http/Requests/StoreBoat.php": r"""<?php
namespace App\Http\Requests;
use Illuminate\Foundation\Http\FormRequest;
class StoreBoat extends FormRequest {
    public function authorize() {
        exec("logger " . $this->input('name'));  //! POST /boats @ StoreBoat.php:4
        return true;
    }
    public function rules() { return ['name' => 'required']; }
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/web.php": r"""<?php
use App\Http\Controllers\BoatController;
use Illuminate\Support\Facades\Route;
Route::post('/boats', [BoatController::class, 'store']);
""",
    },
    "laravel": {
        "app/Http/Controllers/BoatController.php": r"""<?php
namespace App\Http\Controllers;
class BoatController extends Controller {
    public function show($id) { return $id; }
    public function alias($id) { return $id; }
    public function staff() { return 1; }
}
""",
        "app/Http/Kernel.php": r"""<?php
namespace App\Http;
class Kernel extends HttpKernel {
    protected $middleware = [\App\Http\Middleware\Every::class];
    protected $middlewareAliases = ['load' => \App\Http\Middleware\Load::class, 'role' => \App\Http\Middleware\Role::class];
}
""",
        "app/Http/Middleware/Every.php": r"""<?php
namespace App\Http\Middleware;
class Every {
    public function handle($request, $next) {
        shell_exec("logger " . $request->input('ref'));  //! GET /staff @ Kernel.php:4
        return $next($request);
    }
}
""",
        "app/Http/Middleware/Load.php": r"""<?php
namespace App\Http\Middleware;
use Illuminate\Support\Facades\DB;
class Load {
    public function handle($request, $next) {
        DB::select("SELECT * FROM boats WHERE id = " . $request->route('id') . $request->input('q'));  //! GET /alias/{id} @ web.php:6
        return $next($request);
    }
}
""",
        "app/Http/Middleware/Role.php": r"""<?php
namespace App\Http\Middleware;
class Role {
    public function handle($request, $next, $role) {
        exec("logger " . $role);  //! -
        return $next($request);
    }
}
""",
        "app/Http/Middleware/Trace.php": r"""<?php
namespace App\Http\Middleware;
class Trace {
    public function handle($request, $next) {
        exec("logger " . $request->input('ref'));  //! GET /boats/{id} @ web.php:5
        return $next($request);
    }
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/web.php": r"""<?php
use App\Http\Controllers\BoatController;
use App\Http\Middleware\Trace;
use Illuminate\Support\Facades\Route;
Route::get('/boats/{id}', [BoatController::class, 'show'])->middleware(Trace::class);
Route::get('/alias/{id}', [BoatController::class, 'alias'])->middleware('load');
Route::get('/staff', [BoatController::class, 'staff'])->middleware('role:admin');
""",
    },
    "login": {
        "app.js": """const express = require('express');
const mysql = require('mysql2');
const db = mysql.createPool({ host: 'db' });
const app = express();
function tokenAuth(req, res, next) {
  db.query("SELECT * FROM tokens WHERE t = '" + req.headers['x-token'] + "'", (e, rows) => {  //! GET /orders/:id [PUBLIC] @ app.js:18
    if (!rows.length) return res.status(401).end();
    req.user = rows[0];
    next();
  });
}
function loadNote(req, res, next) {
  db.query("SELECT * FROM notes WHERE id = " + req.params.id, (e, rows) => {  //! GET /orders/:id [REQUIRED] @ app.js:18
    req.note = rows[0];
    next();
  });
}
app.get('/orders/:id', tokenAuth, loadNote, (req, res) => res.json(req.note));
app.listen(3000);
""",
        "package.json": """{"name":"login","dependencies":{"express":"4","mysql2":"3"}}
""",
    },
    "mwgo": {
        "go.mod": """module gox

go 1.21

require github.com/gin-gonic/gin v1.9.0
""",
        "main.go": """package main

import (
	"database/sql"
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func loadUser() gin.HandlerFunc {
	return func(c *gin.Context) {
		rows, _ := db.Query("SELECT * FROM users WHERE id = " + c.Param("id"))  //! GET /a/{id} @ main.go:31
		c.Set("user", rows)
		c.Next()
	}
}

func track(c *gin.Context) {
	exec.Command("sh", "-c", "logger "+c.Query("ref")).Run()  //! GET /a/{id} @ main.go:31
	c.Next()
}

func show(c *gin.Context) { c.JSON(http.StatusOK, c.MustGet("user")) }

func main() {
	r := gin.New()
	r.Use(track)
	r.GET("/a/:id", loadUser(), show)
	r.Run()
}
""",
    },
    "mwjs": {
        "app.js": """const express = require('express');
const users = require('./routes/users');
const app = express();
app.get('/a/:id', loadLocal, (req, res) => res.json(req.user));
app.get('/b/:id', users.load, users.show);
app.get('/c/:id', users.loadBy('name'), users.show);
app.use('/d', users.track);
app.get('/d/x', users.show);
app.use(users.every);
const { exec } = require('child_process');
function loadLocal(req, res, next) {
  exec('id ' + req.params.id, (e, out) => { req.user = out; next(); });  //! GET /a/:id @ app.js:4
}
app.listen(3000);
""",
        "db.js": """const mysql = require('mysql2/promise');
module.exports = mysql.createPool({ host: 'db' });
""",
        "package.json": """{"name":"js","dependencies":{"express":"4","mysql2":"3"}}
""",
        "routes/users.js": """const db = require('../db');
const { exec } = require('child_process');
exports.load = async (req, res, next) => {
  req.user = await db.query('SELECT * FROM users WHERE id = ' + req.params.id);  //! GET /b/:id @ app.js:5
  next();
};
exports.loadBy = (col) => async (req, res, next) => {
  req.user = await db.query(`SELECT * FROM users WHERE ${col} = '${req.params.id}'`);  //! GET /c/:id @ app.js:6
  next();
};
exports.show = (req, res) => res.json(req.user);
exports.track = (req, res, next) => {
  exec('logger ' + req.headers['user-agent']);  //! USE /d
  next();
};
exports.every = (req, res, next) => {
  exec('logger2 ' + req.query.ref);  //! GET /d/x @ app.js:9
  next();
};
""",
    },
    "mwpy": {
        "app.py": """import os
from functools import wraps
from flask import Flask, g, request

app = Flask(__name__)


@app.before_request
def track():
    os.system("logger " + request.args.get("ref", ""))  #! ANY /a @ app.py:9


def with_user(fn):
    @wraps(fn)
    def inner(*a, **k):
        os.system("id " + request.args["id"])  #! ANY /a @ app.py:22
        return fn(*a, **k)
    return inner


@app.route("/a")
@with_user
def show():
    return "1"
""",
        "requirements.txt": """flask==3.0
""",
    },
    "nest": {
        "package.json": """{"name":"nest","dependencies":{"@nestjs/core":"10","@nestjs/common":"10","mysql2":"3"}}
""",
        "src/app.module.ts": """import { MiddlewareConsumer, Module, NestModule } from '@nestjs/common';
import { BoatsController } from './boats.controller';
import { TraceMiddleware } from './trace.middleware';

@Module({ controllers: [BoatsController] })
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(TraceMiddleware).forRoutes('*');
  }
}
""",
        "src/boats.controller.ts": """import { Controller, Get, UseGuards, UseInterceptors } from '@nestjs/common';
import { TokenGuard } from './token.guard';
import { LogInterceptor } from './log.interceptor';

@Controller('boats')
export class BoatsController {
  @Get('one')
  @UseGuards(TokenGuard)
  @UseInterceptors(LogInterceptor)
  one() { return 1; }
}
""",
        "src/log.interceptor.ts": """import { CallHandler, ExecutionContext, Injectable, NestInterceptor } from '@nestjs/common';
import { exec } from 'child_process';

@Injectable()
export class LogInterceptor implements NestInterceptor {
  intercept(ctx: ExecutionContext, next: CallHandler) {
    const req = ctx.switchToHttp().getRequest();
    exec('logger ' + req.headers['user-agent']);  //! GET /boats/one @ boats.controller.ts:9
    return next.handle();
  }
}
""",
        "src/main.ts": """import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
async function bootstrap() { const app = await NestFactory.create(AppModule); await app.listen(3000); }
bootstrap();
""",
        "src/token.guard.ts": """import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { exec } from 'child_process';

@Injectable()
export class TokenGuard implements CanActivate {
  canActivate(ctx: ExecutionContext): boolean {
    const req = ctx.switchToHttp().getRequest();
    exec('logger ' + req.query.ref);  //! GET /boats/one @ boats.controller.ts:8
    return true;
  }
}
""",
        "src/trace.middleware.ts": """import { Injectable, NestMiddleware } from '@nestjs/common';
import { Request, Response, NextFunction } from 'express';
import { exec } from 'child_process';

@Injectable()
export class TraceMiddleware implements NestMiddleware {
  use(req: Request, res: Response, next: NextFunction) {
    exec('logger ' + req.query.ref);  //! GET /boats/one @ app.module.ts:8
    next();
  }
}
""",
    },
    "nestg": {
        "package.json": """{"name":"nest","dependencies":{"@nestjs/core":"10","@nestjs/common":"10","mysql2":"3"}}
""",
        "src/app.module.ts": """import { Module } from '@nestjs/common';
import { BoatsController } from './boats.controller';
@Module({ controllers: [BoatsController] })
export class AppModule {}
""",
        "src/boats.controller.ts": """import { Controller, Get, Query } from '@nestjs/common';
import { TrimPipe } from './trim.pipe';

@Controller('boats')
export class BoatsController {
  @Get('one')
  one(@Query('q', TrimPipe) q: string) { return 1; }
}
""",
        "src/key.guard.ts": """import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { exec } from 'child_process';

@Injectable()
export class KeyGuard implements CanActivate {
  canActivate(ctx: ExecutionContext): boolean {
    exec('logger ' + ctx.switchToHttp().getRequest().query.ref);  //! GET /boats/one @ main.ts:4
    return true;
  }
}
""",
        "src/main.ts": """import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { KeyGuard } from './key.guard';
async function bootstrap() { const app = await NestFactory.create(AppModule); app.useGlobalGuards(new KeyGuard()); await app.listen(3000); }
bootstrap();
""",
        "src/trim.pipe.ts": """import { ArgumentMetadata, Injectable, PipeTransform } from '@nestjs/common';
import { exec } from 'child_process';

@Injectable()
export class TrimPipe implements PipeTransform {
  transform(value: string, meta: ArgumentMetadata) {
    exec('logger ' + value);  //! GET /boats/one @ trim.pipe.ts:5
    return value;
  }
}
""",
    },
    "net": {
        "net.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        "Program.cs": """using System.Diagnostics;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.UseMiddleware<TraceMiddleware>();
app.Use(async (ctx, next) => {
    Process.Start("logger", ctx.Request.Query["ref"].ToString());  //! GET /boats/{id} @ Program.cs:5
    await next();
});
app.MapGet("/boats/{id}", (string id) => id);
app.Run();
""",
        "TraceMiddleware.cs": r"""using System.Diagnostics;
public class TraceMiddleware {
    private readonly RequestDelegate _next;
    public TraceMiddleware(RequestDelegate next) { _next = next; }
    public async Task InvokeAsync(HttpContext ctx) {
        Process.Start("sh", "-c \"logger " + ctx.Request.Query["ref"] + "\"");  //! GET /boats/{id} @ Program.cs:4
        await _next(ctx);
    }
}
""",
    },
    "net2": {
        "BoatsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("boats")]
[TraceFilter]
public class BoatsController : ControllerBase {
    [HttpGet("{id}")]
    public string One(string id) => id;
}
""",
        "net2.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        "TraceFilterAttribute.cs": r"""using System.Diagnostics;
using Microsoft.AspNetCore.Mvc.Filters;
public class TraceFilterAttribute : ActionFilterAttribute {
    public override void OnActionExecuting(ActionExecutingContext ctx) {
        Process.Start("sh", "-c \"logger " + ctx.HttpContext.Request.Query["ref"] + "\"");  //! GET /boats/{id} @ BoatsController.cs:4
    }
}
""",
    },
    "net3": {
        "BoatsController.cs": """using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("boats")]
public class BoatsController : ControllerBase {
    [HttpGet("{id}")]
    public string One(string id) => id;
}
""",
        "LogFilter.cs": r"""using System.Diagnostics;
using Microsoft.AspNetCore.Mvc.Filters;
public class LogFilter : IActionFilter {
    public void OnActionExecuting(ActionExecutingContext ctx) {
        Process.Start("sh", "-c \"logger " + ctx.HttpContext.Request.Query["ref"] + "\"");  //! GET /boats/{id} @ LogFilter.cs:3
    }
    public void OnActionExecuted(ActionExecutedContext ctx) { }
}
public class OldFilter : IActionFilter {
    public void OnActionExecuting(ActionExecutingContext ctx) {
        Process.Start("sh", "-c \"logger2 " + ctx.HttpContext.Request.Query["ref"] + "\"");  //! -
    }
    public void OnActionExecuted(ActionExecutedContext ctx) { }
}
""",
        "net3.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        "Program.cs": """var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers(options => options.Filters.Add<LogFilter>());
var app = builder.Build();
app.MapControllers();
app.Run();
""",
    },
    "passport": {
        "app.js": """const express = require('express');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const mysql = require('mysql2');
const db = mysql.createPool({ host: 'db' });
const app = express();
passport.use(new LocalStrategy((username, password, done) => {
  db.query("SELECT * FROM users WHERE name = '" + username + "'", (e, rows) => done(e, rows[0]));  //! POST /login [PUBLIC] @ app.js:7
}));
app.get('/', (req, res) => res.send('home'));
app.post('/login', passport.authenticate('local'), (req, res) => res.redirect('/'));
app.listen(3000);
""",
        "package.json": """{"name":"passport","dependencies":{"express":"4","passport":"0.7","passport-local":"1","mysql2":"3"}}
""",
    },
    "pyd": {
        "main.py": """import os
from fastapi import FastAPI
from pydantic import BaseModel, field_validator

app = FastAPI()


class Boat(BaseModel):
    name: str

    @field_validator("name")
    def check(cls, v):
        os.system("logger " + v)  #! POST /boats @ main.py:8
        return v


class Unused(BaseModel):
    name: str

    @field_validator("name")
    def check(cls, v):
        os.system("logger2 " + v)  #! -
        return v


@app.get("/")
def home():
    return 1


@app.post("/boats")
def add(b: Boat):
    return b
""",
        "requirements.txt": """fastapi==0.110
django==5.0
djangorestframework==3.15
""",
    },
    "rails": {
        "app/controllers/application_controller.rb": """class ApplicationController < ActionController::Base
  before_action :trace

  def trace
    system("logger #{params[:ref]}")  #! GET /boats/{id} @ application_controller.rb:2
  end
end
""",
        "app/controllers/boats_controller.rb": """class BoatsController < ApplicationController
  before_action :set_boat

  def show
    render json: @boat
  end

  private

  def set_boat
    @boat = Boat.where("id = #{params[:id]}").first  #! GET /boats/{id} @ boats_controller.rb:2
  end
end
""",
        "app/controllers/ships_controller.rb": """class ShipsController < ApplicationController
  before_action :set_ship, only: [:show]
  skip_before_action :trace

  def index
    render json: []
  end

  def show
    render json: @ship
  end

  private

  def set_ship
    @ship = Ship.where("id = #{params[:id]}").first  #! GET /ships/{id} @ ships_controller.rb:2
  end

  def lost
    system("logger2 #{params[:ref]}")  #! -
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  resources :boats, only: [:show]
  resources :ships, only: [:index, :show]
end
""",
        "Gemfile": """gem 'rails'
""",
    },
    "slim": {
        "composer.json": """{"require":{"slim/slim":"^4"}}
""",
        "index.php": r"""<?php
use Slim\Factory\AppFactory;
require __DIR__ . '/vendor/autoload.php';
$app = AppFactory::create();
$app->add(function ($request, $handler) {
    exec("logger " . $request->getQueryParams()['ref']);  //! GET /boats/{id} @ index.php:5
    return $handler->handle($request);
});
$app->get('/boats/{id}', function ($request, $response, $args) { return $response; });
$app->run();
""",
    },
    "spring": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        "src/main/java/com/x/AuditInterceptor.java": """package com.x;

import jakarta.servlet.http.*;
import org.springframework.web.servlet.HandlerInterceptor;

public class AuditInterceptor implements HandlerInterceptor {
    @Override
    public void afterCompletion(HttpServletRequest req, HttpServletResponse res, Object handler, Exception e) throws Exception {
        Runtime.getRuntime().exec("audit " + req.getParameter("ref"));  //! GET /boats/{id} @ WebConfig.java:11
    }
}
""",
        "src/main/java/com/x/BoatController.java": """package com.x;

import org.springframework.web.bind.annotation.*;

@RestController
public class BoatController {
    @GetMapping("/boats/{id}")
    public String one(@PathVariable String id) { return id; }

    @GetMapping("/open")
    public String open() { return "ok"; }
}
""",
        "src/main/java/com/x/TokenInterceptor.java": """package com.x;

import jakarta.servlet.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.servlet.HandlerInterceptor;

public class TokenInterceptor implements HandlerInterceptor {
    private JdbcTemplate jdbc;

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) {
        String t = req.getHeader("X-Token");
        jdbc.queryForList("SELECT * FROM tokens WHERE token = '" + t + "'");  //! GET /boats/{id} @ WebConfig.java:10
        return true;
    }
}
""",
        "src/main/java/com/x/TraceFilter.java": """package com.x;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class TraceFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws Exception {
        Runtime.getRuntime().exec("logger " + req.getParameter("ref"));  //! GET /open @ TraceFilter.java:8
        chain.doFilter(req, res);
    }
}
""",
        "src/main/java/com/x/WebConfig.java": """package com.x;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.*;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addInterceptors(InterceptorRegistry r) {
        r.addInterceptor(new TokenInterceptor()).addPathPatterns("/boats/**");
        r.addInterceptor(new AuditInterceptor()).excludePathPatterns("/open");
    }
}
""",
    },
    "spring2": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        "src/main/java/com/y/Advice.java": """package com.y;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

@ControllerAdvice
public class Advice {
    @ModelAttribute
    public void fill(HttpServletRequest req) throws Exception {
        Runtime.getRuntime().exec("logger " + req.getParameter("ref"));  //! POST /boats @ Advice.java:6
    }

    @ExceptionHandler(Exception.class)
    public String failed(HttpServletRequest req, Exception e) throws Exception {
        Runtime.getRuntime().exec("logger2 " + req.getParameter("ref"));  //! POST /boats @ Advice.java:6
        return "error";
    }
}
""",
        "src/main/java/com/y/Boat.java": """package com.y;

public class Boat {
    @Name
    private String name;
}
""",
        "src/main/java/com/y/BoatController.java": """package com.y;

import org.springframework.web.bind.annotation.*;

@RestController
public class BoatController {
    @PostMapping("/boats")
    public String add(@Valid @RequestBody Boat b) { return "ok"; }
}
""",
        "src/main/java/com/y/Name.java": """package com.y;

import jakarta.validation.*;

@Constraint(validatedBy = NameValidator.class)
public @interface Name { }
""",
        "src/main/java/com/y/NameValidator.java": """package com.y;

import jakarta.validation.*;

public class NameValidator implements ConstraintValidator<Name, String> {
    @Override
    public boolean isValid(String value, ConstraintValidatorContext ctx) {
        try { Runtime.getRuntime().exec("logger " + value); } catch (Exception e) { }  //! POST /boats @ NameValidator.java:5
        return true;
    }
}
""",
        "src/main/java/com/y/UnusedResolver.java": """package com.y;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.method.support.*;

public class UnusedResolver implements HandlerMethodArgumentResolver {
    private JdbcTemplate jdbc;

    @Override
    public Object resolveArgument(MethodParameter p, ModelAndViewContainer m, NativeWebRequest req, WebDataBinderFactory f) {
        return jdbc.queryForList("SELECT * FROM t WHERE k = '" + req.getHeader("X-Who") + "'");  //! -
    }
}
""",
        "src/main/java/com/y/WebConfig2.java": """package com.y;

import java.util.List;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig2 implements WebMvcConfigurer {
    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(new WhoResolver());
    }
}
""",
        "src/main/java/com/y/WhoResolver.java": """package com.y;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.method.support.*;

public class WhoResolver implements HandlerMethodArgumentResolver {
    private JdbcTemplate jdbc;

    @Override
    public Object resolveArgument(MethodParameter p, ModelAndViewContainer m, NativeWebRequest req, WebDataBinderFactory f) {
        return jdbc.queryForList("SELECT * FROM t WHERE k = '" + req.getHeader("X-Who") + "'");  //! POST /boats @ WhoResolver.java:6
    }
}
""",
    },
    "userdet": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        "src/main/java/com/z/MemberService.java": """package com.z;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;

@Service
public class MemberService implements UserDetailsService {
    private JdbcTemplate jdbc;

    @Override
    public UserDetails loadUserByUsername(String username) {
        jdbc.queryForList("SELECT * FROM member WHERE name = '" + username + "'");  //! GET /login @ MemberService.java:7
        return null;
    }
}
""",
        "src/main/java/com/z/PageController.java": """package com.z;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

@Controller
public class PageController {
    @GetMapping("/")
    public String home() { return "home"; }

    @GetMapping("/login")
    public String login() { return "login"; }
}
""",
    },
    "errs": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        "src/main/java/a/C.java": """package a;
import org.springframework.web.bind.annotation.*;
@RestController
public class C {
  @GetMapping("/items/{no}") public String one(@PathVariable int no) { return "ok"; }
}
""",
        "src/main/java/a/Errors.java": """package a;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
@ControllerAdvice
@RestController
public class Errors {
  @ExceptionHandler({RuntimeException.class})
  public ResponseEntity<String> any(RuntimeException e) {
    return ResponseEntity.status(500).body(e.getMessage());
  }
}
""",
    },
}


def said(row: dict) -> str:
    """결과 한 건을 표시와 같은 꼴로"""
    steps = row["paths"][0]["steps"] if row.get("paths") else []
    e, b = (next((s for s in steps if s["kind"] == k), None) for k in ("entry", "before"))
    if row["verdict"] == "NO_CALLER" or e is None:
        return "-"
    return e["label"] + (f" [{e['auth']}]" if e["auth"] in ("PUBLIC", "REQUIRED", "LIKELY") else "") + (f" @ {b['file'].split('/')[-1]}:{b['line']}" if b else "")


def main() -> int:
    root = tmpdir.make("ca_before_")
    for repo, files in SRC.items():
        for f, text in files.items():
            p = root / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(root / "src"), "--out", str(root / "out"), "--workers", "1"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT)
    log = r.stdout + r.stderr
    if r.returncode or "Traceback" in log or "판정을 돕는 함수가" in log:
        print(log[-4000:])
        return 1
    found = json.loads((root / "out" / "findings.json").read_text(encoding="utf-8"))
    found = found if isinstance(found, list) else found["findings"]
    bad, seen = [], 0
    for repo, files in SRC.items():
        for f, text in files.items():
            for n, ln in enumerate(text.split("\n"), 1):
                m = re.search(r"  (?://|#)! (.+)$", ln)
                if not m:
                    continue
                seen += 1
                got = {said(x) for x in found if (x["sink"]["repo"], x["sink"]["file"], x["sink"]["line"]) == (repo, f, n) and x["sink"]["cat"] in ("SQLI", "CMDI")}
                if got != {m.group(1)}:
                    bad.append(f"{repo} {f}:{n} {sorted(got) or '결과 없음'}  (맞는 답: {m.group(1)})")
    # $next($request) · next(): 틀이 넣어 준 함수를 부르는 것은 코드 실행이 아니다
    bad += [f"{x['sink']['repo']} {x['sink']['file']}:{x['sink']['line']} 틀이 넣어 준 함수를 부른 것을 코드 실행으로 봤다" for x in found if x["sink"]["cat"] == "CODE"]
    # 검토 묶음이 그 주소의 요청을 보여 주는가 (진입점 함수의 대표 주소가 아니라)
    cands = json.loads((root / "out" / "candidates.json").read_text(encoding="utf-8"))
    cands = cands if isinstance(cands, list) else cands["candidates"]
    c = next((c for c in cands if c["repo"] == "mwjs" and c["file"] == "routes/users.js" and c["line"] == 4), {})
    e = c.get("entry") or {}
    if e.get("path") != "/b/:id" or e.get("method") != "GET" or "GET /b/" not in c.get("request_template", ""):
        bad.append(f"검토 묶음의 주소와 요청: {e.get('method')} {e.get('path')} {c.get('request_template', '')[:60]!r}")
    c = next((c for c in cands if c["repo"] == "errs" and c["cat"] == "XSS"), {})
    if c.get("priority") != "P2" or not any("오류 객체" in x for x in c.get("flags") or ()):          # 오류 글에 보낸 값이 들어갈 때만 위험하다
        bad.append(f"오류 처리기가 돌려주는 오류 글: {c.get('priority')} {c.get('flags')}")
    if any("USE /" in c.get("request_template", "") for c in cands):
        bad.append("요청 원문의 메서드가 USE 다")
    print("\n".join(bad))
    print(f"틀이 부르는 함수 {seen}곳({len(SRC)}개 저장소), 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
