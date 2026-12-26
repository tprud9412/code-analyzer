"""주소를 글자로 적지 않은 등록을 읽는지 본다: 표를 도는 반복문 · 대신 등록해 주는 함수 · 배열째 넘기는 등록 · 이름 붙인 주소

  python tests/unroll_test.py          python tests/unroll_test.py gorilla      (하나만, 판정을 모두 찍는다)

SRC 의 한 덩이가 파일 하나다 (=== 경로). WANT: 묶음 → {"메서드 주소": (판정, 처리 함수)}. 여기 없는 주소가 나와도 틀린 것이다.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir
from router_test import check

sys.stdout.reconfigure(encoding="utf-8")
SRC, WANT = {}, {}
R, U, P = "REQUIRED", "UNKNOWN", "PUBLIC"
N = U                                                        # 저장소 전체에 로그인 검사가 없는 표본

# Flask: 묶음의 표 · 꾸미개를 바로 부른 등록 · 로그인을 붙여 등록해 주는 함수
SRC["flask"] = r'''
=== app.py
from flask import Flask, abort, request, session

app = Flask(__name__)


def login_required(fn):
    def inner(*a, **k):
        if "user" not in session:
            abort(401)
        return fn(*a, **k)
    return inner


def add(path, fn, methods=("GET",)):
    app.add_url_rule(path, endpoint=fn.__name__, view_func=login_required(fn), methods=methods)


def list_boats():
    return "a"


def save_boat():
    return request.form["name"]


def drop_boat(id):
    return id


def list_docks():
    return "d"


def save_dock():
    return request.form["name"]


def ping():
    return "pong"


ROUTES = [
    ("/boats", ["GET"], list_boats),
    ("/boats", ["POST"], save_boat),
    ("/boats/<id>", ["DELETE"], login_required(drop_boat)),
]

for path, methods, fn in ROUTES:
    app.add_url_rule(path, view_func=fn, methods=methods)

app.route("/ping", methods=["GET"])(ping)
add("/docks", list_docks)
add("/docks", save_dock, methods=["POST"])
=== requirements.txt
flask==3.0
'''
WANT["flask"] = {
    "GET /boats": (U, "app.py list_boats"),
    "POST /boats": (U, "app.py save_boat"),
    "DELETE /boats/<id>": (R, "app.py drop_boat"),
    "GET /ping": (U, "app.py ping"),
    "GET /docks": (R, "app.py list_docks"),
    "POST /docks": (R, "app.py save_dock"),
}

# FastAPI: 다른 파일의 사전 표 · 앞 주소가 붙는 라우터 · 표의 줄에 적은 의존성은 없다
SRC["fastapi"] = r'''
=== app/main.py
from fastapi import APIRouter, FastAPI

from app.table import ROUTES
from app.views import drop_item

app = FastAPI()
router = APIRouter(prefix="/v1")
BASE = "/items"

for r in ROUTES:
    router.add_api_route(r["path"], r["endpoint"], methods=r["methods"])
router.add_api_route(BASE + "/{id}", drop_item, methods=["DELETE"])
app.include_router(router)
=== app/table.py
from app import views

ROUTES = [
    {"path": "/items", "endpoint": views.list_items, "methods": ["GET"]},
    {"path": "/items", "endpoint": views.save_item, "methods": ["POST"]},
]
=== app/views.py
async def list_items():
    return []


async def save_item(name: str):
    return name


async def drop_item(id: str):
    return id
=== app/__init__.py
=== requirements.txt
fastapi==0.110
'''
WANT["fastapi"] = {
    "GET /v1/items": (N, "app/views.py list_items"),
    "POST /v1/items": (N, "app/views.py save_item"),
    "DELETE /v1/items/{id}": (N, "app/views.py drop_item"),
}

# FastMCP: 함수 안의 함수가 앞 주소를 받아 표를 돌고, 처리 함수는 이름으로 사전에서 꺼낸다
SRC["mcpui"] = r'''
=== ui.py
from fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse


def register(mcp: FastMCP, secret_prefix: str = "") -> None:
    handlers = _handlers()
    routes: list[tuple[str, list[str], str]] = [
        ("/api/settings/tools", ["GET"], "get_tools"),
        ("/api/settings/tools", ["POST"], "save_tools"),
    ]

    def _mount(prefix: str) -> None:
        for path, methods, key in routes:
            mcp.custom_route(f"{prefix}{path}", methods=methods)(handlers[key])

    mcp.custom_route("/", methods=["GET"])(handlers["root_page"])
    _mount("")
    if secret_prefix:
        _mount(secret_prefix)


def _handlers():
    async def root_page(request: Request):
        return JSONResponse({})

    async def get_tools(request: Request):
        return JSONResponse({})

    async def save_tools(request: Request):
        body = await request.json()
        open("/data/" + body["name"], "w").write(body["text"])
        return JSONResponse({})

    return {"root_page": root_page, "get_tools": get_tools, "save_tools": save_tools}
=== requirements.txt
fastmcp==2.0
'''
WANT["mcpui"] = {
    "GET /": (N, "ui.py root_page"),
    "GET /api/settings/tools": (N, "ui.py get_tools"),
    "POST /api/settings/tools": (N, "ui.py save_tools"),
    "GET /{secret_prefix}/api/settings/tools": (N, "ui.py get_tools"),
    "POST /{secret_prefix}/api/settings/tools": (N, "ui.py save_tools"),
}

# Express: 객체 표 · 묶음 표 · 사전 · 줄마다 다른 미들웨어 · 이름 붙인 주소 · 등록해 주는 함수. 밖으로 보내는 요청(axios)은 라우트가 아니다
SRC["express"] = r'''
=== app.js
const express = require('express');
const axios = require('axios');
const { listItems, saveItem, dropItem, findItem, me } = require('./items');
const { PATHS } = require('./paths');
const app = express();
const router = express.Router();
const auth = (req, res, next) => (req.session.user ? next() : res.status(401).end());
const routes = [
  { method: 'get', path: '/items', use: [], handler: listItems },
  { method: 'post', path: '/items', use: [auth], handler: saveItem },
];
routes.forEach((r) => router[r.method](r.path, ...r.use, r.handler));
const more = [['delete', '/items/:id', dropItem]];
for (const [method, path, handler] of more) router[method](path, handler);
const plain = { '/find': findItem };
Object.entries(plain).forEach(([path, h]) => app.post(path, h));
function route(method, path, handler) {
  app[method]('/v2' + path, auth, handler);
}
const open = (path, handler) => app.get(path, handler);
route('get', '/mine', me);
open('/ping', (req, res) => res.send('pong'));
router.get(PATHS.one, auth, findItem);
const calls = [{ method: 'get', url: '/remote' }];
calls.forEach((c) => axios[c.method](c.url, (r) => r.data));
app.use('/v1', router);
app.listen(3000);
=== items.js
exports.listItems = (req, res) => res.json([]);
exports.saveItem = (req, res) => res.json(req.body);
exports.dropItem = (req, res) => res.json(req.params.id);
exports.findItem = (req, res) => res.json(req.query.q);
exports.me = (req, res) => res.json(req.session.user);
=== paths.js
const BASE = '/things';
exports.PATHS = { all: BASE, one: `${BASE}/:id` };
=== package.json
{"name":"shop","dependencies":{"express":"4","axios":"1"}}
'''
WANT["express"] = {
    "GET /v1/items": (U, "items.js listItems"),
    "POST /v1/items": (R, "items.js saveItem"),
    "DELETE /v1/items/:id": (U, "items.js dropItem"),
    "POST /find": (U, "items.js findItem"),
    "GET /v2/mine": (R, "items.js me"),
    "GET /ping": (U, "app.js <callback:open>"),
    "GET /v1/things/:id": (R, "items.js findItem"),
}

# TypeScript 클래스: 주소를 클래스의 칸에 적고, 라우터도 클래스의 칸이다
SRC["tsclass"] = r'''
=== src/app.ts
import express from 'express';
import { BoatController } from './boat.controller';
import { DockController } from './dock.controller';

class App {
  public app = express();
  constructor(controllers: any[]) {
    controllers.forEach((c) => this.app.use('/', c.router));
  }
}
new App([new BoatController(), new DockController()]);
=== src/boat.controller.ts
import { Router, Request, Response } from 'express';
import { needLogin } from './need-login';

export class BoatController {
  public path = '/boats';
  public router = Router();
  constructor() {
    this.initializeRoutes();
  }
  private initializeRoutes() {
    this.router.get(this.path, this.all);
    this.router.get(`${this.path}/:id`, needLogin, this.one);
    this.router.post(this.path, needLogin, this.make);
  }
  private all = async (req: Request, res: Response) => { res.json([]); };
  private one = async (req: Request, res: Response) => { res.json(req.params.id); };
  private make = async (req: Request, res: Response) => { res.json(req.body); };
}
=== src/dock.controller.ts
import { Router, Request, Response } from 'express';

export class DockController {
  path = '/docks';
  router = Router();
  constructor() {
    this.router.get(this.path, this.all);
  }
  all(req: Request, res: Response) { res.json([]); }
}
=== src/need-login.ts
import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';

export function needLogin(req: Request, res: Response, next: NextFunction) {
  try {
    jwt.verify(req.headers.authorization!.slice(7), process.env.KEY!);
    next();
  } catch {
    res.status(401).end();
  }
}
=== package.json
{"name":"tsclass","dependencies":{"express":"4","jsonwebtoken":"9"}}
'''
WANT["tsclass"] = {
    "GET /boats": (U, "src/boat.controller.ts BoatController.all"),
    "GET /boats/:id": (R, "src/boat.controller.ts BoatController.one"),
    "POST /boats": (R, "src/boat.controller.ts BoatController.make"),
    "GET /docks": (U, "src/dock.controller.ts DockController.all"),
}

# gorilla: 표가 다른 파일(routes.go)에 있고 순서로 적은 줄과 이름으로 적은 줄이 섞였다. 처리 함수를 로거로 감싼다
SRC["gorilla"] = r'''
=== go.mod
module harbor

go 1.21

require github.com/gorilla/mux v1.8.0
=== handlers.go
package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func Index(w http.ResponseWriter, r *http.Request)    {}
func BoatMake(w http.ResponseWriter, r *http.Request) { r.FormValue("name") }
func BoatDrop(w http.ResponseWriter, r *http.Request) { _ = mux.Vars(r)["id"] }
=== router.go
package main

import (
	"log"
	"net/http"

	"github.com/gorilla/mux"
)

func Logger(inner http.Handler, name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inner.ServeHTTP(w, r)
		log.Println(name, r.Method)
	})
}

func NewRouter() *mux.Router {
	router := mux.NewRouter().StrictSlash(true)
	for _, route := range routes {
		var handler http.Handler
		handler = route.HandlerFunc
		handler = Logger(handler, route.Name)
		router.Methods(route.Method).Path(route.Pattern).Name(route.Name).Handler(handler)
	}
	return router
}

func main() { http.ListenAndServe(":8080", NewRouter()) }
=== routes.go
package main

import "net/http"

type Route struct {
	Name        string
	Method      string
	Pattern     string
	HandlerFunc http.HandlerFunc
}

type Routes []Route

var routes = Routes{
	Route{"Index", "GET", "/", Index},
	{"BoatMake", "POST", "/boats", BoatMake},
	{Name: "BoatDrop", Method: "DELETE", Pattern: "/boats/{id}", HandlerFunc: BoatDrop},
}
'''
WANT["gorilla"] = {
    "GET /": (N, "handlers.go Index"),
    "POST /boats": (N, "handlers.go BoatMake"),
    "DELETE /boats/{id}": (N, "handlers.go BoatDrop"),
}

# net/http: 로그인을 붙여 등록하는 메서드. gin: 함수가 돌려주는 표를 묶음에 건다
SRC["gostd"] = r'''
=== go.mod
module harbor

go 1.22
=== main.go
package main

import "net/http"

type Server struct{ mux *http.ServeMux }

func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer x" {
			http.Error(w, "no", 401)
			return
		}
		h(w, r)
	}
}

func (s *Server) handle(pattern string, h http.HandlerFunc) {
	s.mux.HandleFunc(pattern, s.auth(h))
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {}
func (s *Server) save(w http.ResponseWriter, r *http.Request) { r.FormValue("name") }
func (s *Server) ping(w http.ResponseWriter, r *http.Request) {}

func (s *Server) routes() {
	s.handle("GET /items", s.list)
	s.handle("POST /items", s.save)
	s.mux.HandleFunc("/ping", s.ping)
}

func main() {
	s := &Server{mux: http.NewServeMux()}
	s.routes()
	http.ListenAndServe(":8080", s.mux)
}
'''
WANT["gostd"] = {
    "GET /items": (R, "main.go Server.list"),
    "POST /items": (R, "main.go Server.save"),
    "ANY /ping": (U, "main.go Server.ping"),
}
SRC["gin"] = r'''
=== cmd/main.go
package main

import (
	"net/http"
	"os"

	"github.com/gin-gonic/gin"

	"harbor/internal/boat"
)

var key = os.Getenv("BOAT_KEY")

func needKey() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.GetHeader("X-Key") != key {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func main() {
	r := gin.New()
	open := r.Group("/open")
	api := r.Group("/api", needKey())
	h := &boat.Handler{}
	for _, rt := range h.Routes() {
		api.Handle(rt.Method, rt.Path, rt.Do)
	}
	for path, do := range map[string]gin.HandlerFunc{"/ping": h.Ping, "/version": h.Version} {
		open.GET(path, do)
	}
	r.Run()
}
=== go.mod
module harbor

go 1.21

require github.com/gin-gonic/gin v1.9.0
=== internal/boat/boat.go
package boat

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

type Route struct {
	Method, Path string
	Do           gin.HandlerFunc
}

type Handler struct{}

func (h *Handler) Routes() []Route {
	return []Route{
		{http.MethodGet, "/boats", h.List},
		{http.MethodPost, "/boats/:id/crew", h.AddCrew},
	}
}

func (h *Handler) List(c *gin.Context)    {}
func (h *Handler) AddCrew(c *gin.Context) { c.Param("id") }
func (h *Handler) Ping(c *gin.Context)    {}
func (h *Handler) Version(c *gin.Context) {}
'''
WANT["gin"] = {
    "GET /api/boats": (R, "internal/boat/boat.go Handler.List"),
    "POST /api/boats/{id}/crew": (R, "internal/boat/boat.go Handler.AddCrew"),
    "GET /open/ping": (U, "internal/boat/boat.go Handler.Ping"),
    "GET /open/version": (U, "internal/boat/boat.go Handler.Version"),
}

# hapi: 다른 파일의 배열째 넘긴다. 기본 인증을 정해 두면 auth: false 만 열린다
SRC["hapi"] = r'''
=== handlers.js
exports.list = async (request, h) => [];
exports.save = async (request, h) => request.payload.name;
exports.login = async (request, h) => request.payload.id;
=== index.js
const Hapi = require('@hapi/hapi');
const routes = require('./routes');
const init = async () => {
  const server = Hapi.server({ port: 3000 });
  await server.register(require('@hapi/jwt'));
  server.auth.strategy('jwt', 'jwt', { keys: process.env.KEY, verify: { aud: 'a', iss: 'b', sub: false }, validate: () => ({ isValid: true }) });
  server.auth.default('jwt');
  server.route(routes);
  await server.start();
};
init();
=== package.json
{"name":"hapi","dependencies":{"@hapi/hapi":"21","@hapi/jwt":"3"}}
=== routes.js
const h = require('./handlers');
module.exports = [
  { method: 'GET', path: '/items', handler: h.list },
  { method: ['POST', 'PUT'], path: '/items', handler: h.save },
  { method: 'POST', path: '/login', handler: h.login, options: { auth: false } },
];
'''
WANT["hapi"] = {
    "GET /items": (R, "handlers.js list"),
    "POST /items": (R, "handlers.js save"),
    "PUT /items": (R, "handlers.js save"),
    "POST /login": (P, "handlers.js login"),
}

# Fastify: 줄마다 route() · 줄에 적은 preHandler
SRC["fastify"] = r'''
=== ctl.js
exports.list = async (request, reply) => [];
exports.save = async (request, reply) => request.body.name;
=== index.js
const fastify = require('fastify')();
const routes = require('./routes');
routes.forEach((route) => fastify.route(route));
fastify.listen({ port: 3000 });
=== need.js
const jwt = require('jsonwebtoken');
module.exports = async function needLogin(request, reply) {
  try {
    request.user = jwt.verify(request.headers.authorization.slice(7), process.env.KEY);
  } catch (e) {
    return reply.code(401).send();
  }
};
=== package.json
{"name":"fasti","dependencies":{"fastify":"4","jsonwebtoken":"9"}}
=== routes.js
const c = require('./ctl');
const needLogin = require('./need');
const routes = [
  { method: 'GET', url: '/items', handler: c.list },
  { method: 'POST', url: '/items', preHandler: needLogin, handler: c.save },
];
module.exports = routes;
'''
WANT["fastify"] = {
    "GET /items": (U, "ctl.js list"),
    "POST /items": (R, "ctl.js save"),
}

# 주소를 여럿 적은 배열 · 읽지 못하는 표(주소만 모른다) · 기본값으로 받은 주소 · 다른 사이트를 부르는 api.get 은 라우트가 아니다
SRC["odd"] = r'''
=== py/hook.py
from fastapi import FastAPI

from sdk import dispatcher


async def on_hook(request):
    return await request.json()


async def alive():
    return "ok"


def make(prefix: str = "/hooks") -> FastAPI:
    app = FastAPI()
    for path in dispatcher.paths.values():
        app.add_api_route(path, on_hook, methods=["POST"])
    app.add_api_route(prefix + "/alive", alive, methods=["GET"])
    return app
=== web/index.js
const express = require('express');
const api = require('./client');
const app = express();
const wellKnown = ['/.well-known/a', '/.well-known/b'];
app.get(wellKnown, (req, res) => res.json({}));
const onDone = (r) => r.data;
api.get(process.env.REMOTE, onDone);
app.listen(3000);
=== web/client.js
module.exports = require('axios').create({});
=== svc/main.go
package main

import "net/http"

type Proxy struct{ cfg Config }
type Config struct{ PathPrefix string }

func (p *Proxy) health(w http.ResponseWriter, r *http.Request) {}

func (p *Proxy) Handler() http.Handler {
	mux := http.NewServeMux()
	pfx := p.cfg.PathPrefix
	mux.HandleFunc("GET "+pfx+"/health", p.health)
	return mux
}

func main() { http.ListenAndServe(":8080", (&Proxy{}).Handler()) }
=== go.mod
module svc

go 1.22
=== package.json
{"name":"odd","dependencies":{"express":"4","axios":"1"}}
=== requirements.txt
fastapi==0.110
'''
WANT["odd"] = {
    "POST /{path}": (U, "py/hook.py on_hook"),
    "GET /hooks/alive": (U, "py/hook.py alive"),
    "GET /.well-known/a": (U, "web/index.js <callback:app.get>"),
    "GET /.well-known/b": (U, "web/index.js <callback:app.get>"),
    "GET /{PathPrefix}/health": (U, "svc/main.go Proxy.health"),
}


def main() -> int:
    only = sys.argv[1:]
    bad, n = check(tmpdir.make("ca_unroll_"), SRC, WANT, only)
    print("\n".join(bad))
    print(f"글자로 적지 않은 주소: 묶음 {len(only or SRC)}개, 주소 {n}개 가운데 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
