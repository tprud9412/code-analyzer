"""응답을 내보내는 방식 시험(out_forms_test.py)의 표본. 줄 끝의 `BAD 이름` 은 브라우저가 태그로 읽는 자리, `SAFE 이름` 은 그렇지 않은 자리다.

이 시험을 위해 지어낸 것이다. 규칙을 고치면서 함께 맞춘 표본이라, 여기서 다 맞는다는 것이 처음 보는 코드에서도 다 맞는다는 뜻은 아니다.
"""
SRC = {
    "o_pyraw": {
        "app.py": r'''import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse


class Join(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(("<h1>" + q + "</h1>").encode())  # BAD join


class Fstr(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"<h1>{q}</h1>".encode("utf-8"))  # BAD fstr


class Bytes(BaseHTTPRequestHandler):
    def do_POST(self):
        q = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(bytes("<p>%s</p>" % q, "utf-8"))  # BAD bytes


class Grown(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        page = "<html><body>"
        page += "<h2>%s</h2>" % len(q)
        page += "<p>" + q["name"][0] + "</p>"
        page += "</body></html>"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(page.encode())  # BAD grown


class Json(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"q": q}).encode())  # SAFE json


class Plain(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(("hello " + q).encode())  # SAFE plain


class Escaped(BaseHTTPRequestHandler):
    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(("<h1>" + html.escape(q) + "</h1>").encode())  # SAFE escaped


class Shared(BaseHTTPRequestHandler):
    def reply(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())  # BAD shared

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.reply(200, "<h1>" + q + "</h1>", "text/html")

    def do_POST(self):
        self.reply(200, json.dumps({"q": self.path}))


class Data(BaseHTTPRequestHandler):
    def answer(self, body, ctype="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode())  # SAFE data

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.answer(json.dumps({"q": q}))

    def do_POST(self):
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        self.answer("ok " + q, ctype="text/plain")


HTTPServer(("", 8000), Join).serve_forever()
''',
    },
    "o_aio": {
        "app.py": r'''import html
from aiohttp import web

routes = web.RouteTableDef()


@routes.get("/a")
async def a(request):
    q = request.query.get("q", "")
    return web.Response(text="<h1>" + q + "</h1>", content_type="text/html")  # BAD a


@routes.get("/b")
async def b(request):
    q = request.query.get("q", "")
    return web.Response(body=f"<h1>{q}</h1>".encode(), content_type="text/html")  # BAD b


@routes.get("/c")
async def c(request):
    return web.Response(text="hello " + request.query["q"])  # SAFE c


@routes.get("/d")
async def d(request):
    return web.json_response({"q": request.query["q"]})  # SAFE d


@routes.get("/e")
async def e(request):
    q = html.escape(request.query.get("q", ""))
    return web.Response(text="<h1>" + q + "</h1>", content_type="text/html")  # SAFE e


app = web.Application()
app.add_routes(routes)
''',
    },
    "o_tornado": {
        "app.py": r'''import tornado.escape
import tornado.web


class A(tornado.web.RequestHandler):
    def get(self):
        q = self.get_argument("q")
        self.write("<h1>" + q + "</h1>")  # BAD a


class B(tornado.web.RequestHandler):
    def get(self):
        q = self.get_argument("q")
        self.write({"q": q})  # SAFE b


class C(tornado.web.RequestHandler):
    def get(self):
        q = self.get_argument("q")
        self.write("<h1>" + tornado.escape.xhtml_escape(q) + "</h1>")  # SAFE c


class D(tornado.web.RequestHandler):
    def get(self):
        q = self.get_argument("q")
        self.finish("<h1>%s</h1>" % q)  # BAD d


class E(tornado.web.RequestHandler):
    def get(self):
        self.set_header("Content-Type", "text/plain")
        self.write("hello " + self.get_argument("q"))  # SAFE e


app = tornado.web.Application([(r"/a", A), (r"/b", B), (r"/c", C), (r"/d", D), (r"/e", E)])
''',
    },
    "o_falcon": {
        "app.py": r'''import falcon


class A:
    def on_get(self, req, resp):
        resp.content_type = falcon.MEDIA_HTML
        resp.text = "<h1>" + req.get_param("q") + "</h1>"  # BAD a


class B:
    def on_get(self, req, resp):
        resp.media = {"q": req.get_param("q")}  # SAFE b


class C:
    def on_get(self, req, resp):
        resp.content_type = "text/html"
        resp.body = f"<h1>{req.params['q']}</h1>"  # BAD c


app = falcon.App()
app.add_route("/a", A())
app.add_route("/b", B())
app.add_route("/c", C())
''',
    },
    "o_flask": {
        "app.py": r'''from flask import Flask, Response, jsonify, make_response, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/a")
def a():
    return "<h1>" + request.args["q"] + "</h1>"  # BAD a


@app.route("/b")
def b():
    q = request.args.get("q")
    return f"<h1>{q}</h1>"  # BAD b


@app.route("/c")
def c():
    return Response("<h1>" + request.args["q"], mimetype="text/html")  # BAD c


@app.route("/d")
def d():
    resp = make_response("<h1>%s</h1>" % request.args["q"])  # BAD d
    resp.headers["X-Page"] = "d"
    return resp


@app.route("/e")
def e():
    return "<h1>Not found: " + request.args["q"], 404  # BAD e


@app.route("/f")
def f():
    return request.args["q"]  # BAD f


@app.route("/g")
def g():
    return jsonify(q=request.args["q"])  # SAFE g


@app.route("/h")
def h():
    return {"q": request.args["q"]}  # SAFE h


@app.route("/i")
def i():
    return Response(request.args["q"], mimetype="text/plain")  # SAFE i


@app.route("/j")
def j():
    return "<h1>%s</h1>" % escape(request.args["q"])  # SAFE j


@app.route("/k")
def k():
    page = "<table>"
    for r in range(3):
        page += "<tr><td>%d</td></tr>" % r
    page += "<caption>" + request.args["q"] + "</caption></table>"  # BAD k
    return page
''',
    },
    "o_django": {
        "manage.py": "import django\n",
        "shop/urls.py": r'''from django.urls import path

from . import api, pages, views

urlpatterns = [path("g", api.g), path("h", api.Note.as_view()), path("k", pages.k), path("a", views.a), path("b", views.b), path("c", views.c), path("d", views.d), path("e", views.e), path("f", views.f)]
''',
        "shop/api.py": r'''from django.http import HttpResponse
from rest_framework import serializers
from rest_framework.decorators import api_view
from rest_framework.response import Response
from rest_framework.views import APIView


@api_view(["GET"])
def g(request):
    return Response("<h1>" + request.GET["q"] + "</h1>")  # SAFE g


class NoteSerializer(serializers.Serializer):
    text = serializers.CharField()


class Note(APIView):
    def post(self, request):
        serializer = NoteSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(serializer.errors, status=400)  # SAFE h
        return Response({"message": "saved " + request.data["text"]}, status=200)  # SAFE i

    def get(self, request):
        made = Response({"q": request.GET["q"]})
        if request.GET.get("raw"):
            return HttpResponse("<h1>" + request.GET["q"] + "</h1>")  # BAD j
        return made  # SAFE l
''',
        "shop/pages.py": r'''from rest_framework.decorators import api_view, renderer_classes
from rest_framework.renderers import StaticHTMLRenderer
from rest_framework.response import Response


@api_view(["GET"])
@renderer_classes([StaticHTMLRenderer])
def k(request):
    return Response("<h1>" + request.GET["q"] + "</h1>")  # BAD k
''',
        "shop/views.py": r'''from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import render
from django.utils.html import format_html
from django.utils.safestring import mark_safe


def a(request):
    return HttpResponse("<h1>" + request.GET["q"] + "</h1>")  # BAD a


def b(request):
    return HttpResponse(request.GET["q"], content_type="text/plain")  # SAFE b


def c(request):
    return JsonResponse({"q": request.GET["q"]})  # SAFE c


def d(request):
    return HttpResponse(format_html("<b>{}</b>", request.GET["q"]))  # SAFE d


def e(request):
    title = mark_safe("<b>" + request.GET["q"] + "</b>")  # BAD e
    return render(request, "e.html", {"title": title})


def f(request):
    return HttpResponseBadRequest(f"<p>bad value {request.GET['q']}</p>")  # BAD f
''',
    },
    "o_fastapi": {
        "app.py": r'''from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse

app = FastAPI()


@app.get("/a")
def a(q: str):
    return HTMLResponse("<h1>" + q + "</h1>")  # BAD a


@app.get("/b")
def b(q: str):
    return HTMLResponse(content=f"<h1>{q}</h1>", status_code=200)  # BAD b


@app.get("/c", response_class=HTMLResponse)
def c(q: str):
    return "<h1>" + q + "</h1>"  # BAD c


@app.get("/d")
def d(q: str):
    return {"q": q}  # SAFE d


@app.get("/e")
def e(q: str):
    return PlainTextResponse("hello " + q)  # SAFE e


@app.get("/f")
def f(q: str):
    return "<h1>" + q + "</h1>"  # SAFE f


@app.get("/g")
def g(q: str):
    return StreamingResponse(iter(["<h1>" + q + "</h1>"]), media_type="text/html")  # BAD g
''',
    },
    "o_pymisc": {
        "bottle_app.py": r'''from bottle import request, response, route, run


@route("/ba")
def ba():
    return "<h1>" + request.query.q + "</h1>"  # BAD ba


@route("/bb")
def bb():
    return {"q": request.query.q}  # SAFE bb


run(host="0.0.0.0", port=8080)
''',
        "cherry_app.py": r'''import cherrypy


class Root:
    @cherrypy.expose
    def ca(self, q=""):
        return "<h1>" + q + "</h1>"  # BAD ca


cherrypy.quickstart(Root())
''',
        "sanic_app.py": r'''from sanic import Sanic
from sanic.response import html, json, text

app = Sanic("s")


@app.get("/sa")
async def sa(request):
    return html("<h1>" + request.args.get("q") + "</h1>")  # BAD sa


@app.get("/sb")
async def sb(request):
    return text("hello " + request.args.get("q"))  # SAFE sb


@app.get("/sc")
async def sc(request):
    return json({"q": request.args.get("q")})  # SAFE sc
''',
        "wsgi_app.py": r'''from urllib.parse import parse_qs


def application(environ, start_response):
    q = parse_qs(environ["QUERY_STRING"]).get("q", [""])[0]
    start_response("200 OK", [("Content-Type", "text/html")])
    return [("<h1>" + q + "</h1>").encode()]  # BAD wa
''',
    },
    "o_express": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r'''const express = require('express');
const he = require('he');
const app = express();

app.get('/a', (req, res) => {
  res.send('<h1>' + req.query.q + '</h1>'); // BAD a
});
app.get('/b', (req, res) => {
  res.send(req.query.q); // BAD b
});
app.get('/c', (req, res) => {
  res.end('<h1>' + req.query.q + '</h1>'); // BAD c
});
app.get('/d', (req, res) => {
  res.write(`<h1>${req.query.q}</h1>`); // BAD d
  res.end();
});
app.get('/e', (req, res) => {
  res.status(404).send('Not found: ' + req.query.q); // BAD e
});
app.get('/f', (req, res) => {
  res.json({ q: req.query.q }); // SAFE f
});
app.get('/g', (req, res) => {
  res.type('text/plain').send(req.query.q); // SAFE g
});
app.get('/h', (req, res) => {
  res.send({ q: req.query.q }); // SAFE h
});
app.get('/i', (req, res) => {
  res.send(`<p>${he.encode(req.query.q)}</p>`); // SAFE i
});
app.get('/j', (req, res) => {
  let page = '<ul>';
  for (let n = 0; n < 3; n++) page += '<li>' + n + '</li>';
  page += '<li>' + req.query.q + '</li></ul>'; // BAD j
  res.send(page);
});
app.get('/k', (req, res) => {
  res.set('Content-Type', 'text/html');
  res.send(Buffer.from('<h1>' + req.query.q + '</h1>')); // BAD k
});
app.get('/l', (req, res) => {
  const rows = [].concat(req.query.q).map((x) => `<li>${x}</li>`).join('');
  res.send(`<ul>${rows}</ul>`); // BAD l
});
app.get('/m', (req, res) => {
  const out = { user: null };
  out.user = req.query.q;
  res.send(out); // SAFE m
});
app.listen(3000);
''',
    },
    "o_node": {
        "package.json": '{"dependencies": {}}\n',
        "server.js": r'''const http = require('http');
const url = require('url');

http.createServer((req, res) => {
  const { query, pathname } = url.parse(req.url, true);
  if (pathname === '/a') {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<h1>' + query.q + '</h1>'); // BAD a
  }
}).listen(3000);

http.createServer((req, res) => {
  const { query } = url.parse(req.url, true);
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ q: query.q })); // SAFE b
}).listen(3001);

http.createServer((req, res) => {
  const { query } = url.parse(req.url, true);
  res.setHeader('Content-Type', 'text/plain');
  res.end('hello ' + query.q); // SAFE c
}).listen(3002);

function page(res, code, body, type) {
  res.writeHead(code, { 'Content-Type': type });
  res.end(body); // BAD d
}

function data(res, body, type) {
  res.writeHead(200, { 'Content-Type': type });
  res.end(body); // SAFE e
}

http.createServer((req, res) => {
  const { query } = url.parse(req.url, true);
  if (query.raw) return data(res, JSON.stringify({ q: query.q }), 'application/json');
  page(res, 200, '<h1>' + query.q + '</h1>', 'text/html');
}).listen(3003);
''',
    },
    "o_koa": {
        "package.json": '{"dependencies": {"koa": "2", "@koa/router": "12"}}\n',
        "app.js": r'''const Koa = require('koa');
const Router = require('@koa/router');
const app = new Koa();
const router = new Router();

router.get('/a', async (ctx) => {
  ctx.body = '<h1>' + ctx.query.q + '</h1>'; // BAD a
});
router.get('/b', async (ctx) => {
  ctx.body = { q: ctx.query.q }; // SAFE b
});
router.get('/c', async (ctx) => {
  ctx.type = 'text/html';
  ctx.response.body = `<h1>${ctx.request.query.q}</h1>`; // BAD c
});
router.get('/d', async (ctx) => {
  ctx.type = 'text/plain';
  ctx.body = 'hello ' + ctx.query.q; // SAFE d
});
app.use(router.routes());
app.listen(3000);
''',
    },
    "o_fastify": {
        "package.json": '{"dependencies": {"fastify": "4"}}\n',
        "app.js": r'''const fastify = require('fastify')();

fastify.get('/a', async (request, reply) => {
  reply.type('text/html').send('<h1>' + request.query.q + '</h1>'); // BAD a
});
fastify.get('/b', async (request, reply) => {
  reply.send({ q: request.query.q }); // SAFE b
});
fastify.get('/c', async (request, reply) => {
  reply.header('Content-Type', 'text/html; charset=utf-8').send(`<h1>${request.query.q}</h1>`); // BAD c
});
fastify.get('/d', async (request, reply) => {
  return { q: request.query.q }; // SAFE d
});
fastify.listen({ port: 3000 });
''',
    },
    "o_hono": {
        "package.json": '{"dependencies": {"hono": "4"}}\n',
        "src/index.ts": r'''import { Hono } from 'hono';

const app = new Hono();

app.get('/a', (c) => {
  return c.html('<h1>' + c.req.query('q') + '</h1>'); // BAD a
});
app.get('/b', (c) => {
  return c.text('hello ' + c.req.query('q')); // SAFE b
});
app.get('/c', (c) => {
  return c.json({ q: c.req.query('q') }); // SAFE c
});
app.get('/d', (c) => {
  c.header('Content-Type', 'text/html');
  return c.body(`<h1>${c.req.query('q')}</h1>`); // BAD d
});

export default app;
''',
    },
    "o_next": {
        "package.json": '{"dependencies": {"next": "14", "react": "18"}}\n',
        "app/api/a/route.ts": r'''export async function GET(request: Request) {
  const q = new URL(request.url).searchParams.get('q');
  return new Response('<h1>' + q + '</h1>', { headers: { 'Content-Type': 'text/html' } }); // BAD a
}
''',
        "app/api/b/route.ts": r'''import { NextRequest, NextResponse } from 'next/server';

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get('q');
  return new NextResponse(`<h1>${q}</h1>`, { headers: { 'content-type': 'text/html; charset=utf-8' } }); // BAD b
}
''',
        "app/api/c/route.ts": r'''import { NextRequest, NextResponse } from 'next/server';

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get('q');
  return NextResponse.json({ q }); // SAFE c
}
''',
        "app/api/d/route.ts": r'''export async function GET(request: Request) {
  const q = new URL(request.url).searchParams.get('q');
  return new Response('hello ' + q); // SAFE d
}
''',
        "pages/api/e.ts": r'''import type { NextApiRequest, NextApiResponse } from 'next';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  res.setHeader('Content-Type', 'text/html');
  res.send('<h1>' + req.query.q + '</h1>'); // BAD e
}
''',
    },
    "o_lambda": {
        "package.json": '{"dependencies": {"aws-lambda": "1"}}\n',
        "serverless.yml": r'''service: s
provider:
  name: aws
  runtime: nodejs20.x
functions:
  page:
    handler: src/page.handler
    events:
      - httpApi: 'GET /page'
  data:
    handler: src/data.handler
    events:
      - httpApi: 'GET /data'
''',
        "src/page.js": r'''exports.handler = async (event) => {
  const q = event.queryStringParameters.q;
  return { // BAD a
    statusCode: 200,
    headers: { 'Content-Type': 'text/html' },
    body: '<h1>' + q + '</h1>',
  };
};
''',
        "src/data.js": r'''exports.handler = async (event) => {
  const q = event.queryStringParameters.q;
  return { statusCode: 200, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ q }) }; // SAFE b
};
''',
    },
    "o_nest": {
        "package.json": '{"dependencies": {"@nestjs/common": "10"}}\n',
        "src/page.controller.ts": r'''import { Controller, Get, Header, Query, Res } from '@nestjs/common';
import { Response } from 'express';

@Controller('page')
export class PageController {
  @Get('a')
  @Header('Content-Type', 'text/html')
  a(@Query('q') q: string) {
    return '<h1>' + q + '</h1>'; // BAD a
  }

  @Get('b')
  b(@Query('q') q: string) {
    return { q }; // SAFE b
  }

  @Get('c')
  c(@Query('q') q: string, @Res() res: Response) {
    res.send(`<h1>${q}</h1>`); // BAD c
  }

  @Get('d')
  d(@Query('q') q: string) {
    return `<h1>${q}</h1>`; // BAD d
  }
}
''',
    },
    "o_servlet": {
        "pom.xml": "<project></project>\n",
        "src/main/java/A.java": r'''import java.io.IOException;
import java.io.PrintWriter;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

@WebServlet("/a")
public class A extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.getWriter().println("<h1>" + req.getParameter("q") + "</h1>"); // BAD a
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        PrintWriter out = resp.getWriter();
        out.write(req.getParameter("q")); // BAD b
    }

    protected void doPut(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("application/json");
        resp.getWriter().write("{\"q\": \"" + req.getParameter("q") + "\"}"); // SAFE c
    }

    protected void doDelete(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.getOutputStream().write(("<h1>" + req.getParameter("q") + "</h1>").getBytes()); // BAD d
    }

}

@WebServlet("/b")
class B extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        StringBuilder sb = new StringBuilder("<ul>");
        sb.append("<li>one</li>");
        sb.append("<li>").append(req.getParameter("q")).append("</li>");
        resp.setContentType("text/html");
        resp.getWriter().print(sb.toString()); // BAD e
    }

    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String html = String.format("<h1>%s</h1>", req.getParameter("q"));
        resp.getOutputStream().print(html); // BAD f
    }

    protected void doPut(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        byte[] file = store.read(req.getParameter("name"));
        ServletOutputStream out = resp.getOutputStream();
        out.write(file); // SAFE g
    }
}
''',
    },
    "o_spring": {
        "pom.xml": "<project></project>\n",
        "src/main/java/P.java": r'''import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

@RestController
public class P {
    @GetMapping("/a")
    public String a(@RequestParam String q) {
        return "<h1>" + q + "</h1>"; // BAD a
    }

    @GetMapping("/b")
    public ResponseEntity<String> b(@RequestParam String q) {
        return ResponseEntity.ok("<h1>" + q + "</h1>"); // BAD b
    }

    @GetMapping("/c")
    public ResponseEntity<String> c(@RequestParam String q) {
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<h1>" + q + "</h1>"); // BAD c
    }

    @GetMapping(value = "/d", produces = "application/json")
    public String d(@RequestParam String q) {
        return "{\"q\":\"" + q + "\"}"; // SAFE d
    }

    @GetMapping("/e")
    public Row e(@RequestParam String q) {
        return new Row(q); // SAFE e
    }

    @GetMapping("/f")
    public String f(@RequestParam String q) {
        return "<h1>" + HtmlUtils.htmlEscape(q) + "</h1>"; // SAFE f
    }

    @GetMapping("/g")
    public String g(@RequestParam String q) {
        StringBuilder sb = new StringBuilder();
        sb.append("<table>");
        sb.append("<tr><td>" + q + "</td></tr>"); // BAD g
        return sb.toString();
    }

    @GetMapping("/h")
    public String h(@RequestParam String q) {
        String page = "<p>one</p>";
        page = page + "<p>" + q + "</p>";
        return page; // BAD h
    }
}
''',
    },
    "o_jvm": {
        "pom.xml": "<project></project>\n",
        "src/main/java/J.java": r'''import io.javalin.Javalin;

public class J {
    public static void main(String[] args) {
        Javalin app = Javalin.create().start(7000);
        app.get("/a", ctx -> {
            ctx.html("<h1>" + ctx.queryParam("q") + "</h1>"); // BAD ja
        });
        app.get("/b", ctx -> {
            ctx.result("hello " + ctx.queryParam("q")); // SAFE jb
        });
        app.get("/c", ctx -> {
            ctx.json(new Row(ctx.queryParam("q"))); // SAFE jc
        });
    }
}
''',
        "src/main/java/S.java": r'''import static spark.Spark.*;

public class S {
    public static void main(String[] args) {
        get("/sa", (req, res) -> {
            return "<h1>" + req.queryParams("q") + "</h1>"; // BAD sa
        });
        get("/sc", (req, res) -> "<h1>" + req.queryParams("q") + "</h1>"); // BAD sc
        get("/sb", (req, res) -> {
            res.type("application/json");
            return "{\"q\":\"" + req.queryParams("q") + "\"}"; // SAFE sb
        });
    }
}
''',
        "src/main/java/H.java": r'''import com.sun.net.httpserver.*;
import java.io.*;
import java.net.InetSocketAddress;

public class H {
    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(8000), 0);
        server.createContext("/ha", new Page());
        server.createContext("/hb", exchange -> {
            String q = exchange.getRequestURI().getQuery();
            exchange.sendResponseHeaders(200, 0);
            exchange.getResponseBody().write(("<h1>" + q + "</h1>").getBytes()); // BAD hb
        });
        server.start();
    }

    static class Page implements HttpHandler {
        public void handle(HttpExchange exchange) throws IOException {
            String q = exchange.getRequestURI().getQuery();
            byte[] body = ("<h1>" + q + "</h1>").getBytes();
            exchange.sendResponseHeaders(200, body.length);
            OutputStream os = exchange.getResponseBody();
            os.write(body); // BAD ha
            os.close();
        }
    }
}
''',
        "src/main/java/R.java": r'''import javax.ws.rs.*;
import javax.ws.rs.core.*;

@Path("/r")
public class R {
    @GET
    @Path("/a")
    @Produces("text/html")
    public String a(@QueryParam("q") String q) {
        return "<h1>" + q + "</h1>"; // BAD ra
    }

    @GET
    @Path("/b")
    @Produces(MediaType.APPLICATION_JSON)
    public String b(@QueryParam("q") String q) {
        return "{\"q\":\"" + q + "\"}"; // SAFE rb
    }

    @GET
    @Path("/c")
    public Response c(@QueryParam("q") String q) {
        return Response.ok("<h1>" + q + "</h1>", MediaType.TEXT_HTML).build(); // BAD rc
    }
}
''',
        "src/main/java/V.java": r'''import io.vertx.core.AbstractVerticle;
import io.vertx.ext.web.Router;

public class V extends AbstractVerticle {
    public void start() {
        Router router = Router.router(vertx);
        router.get("/va").handler(ctx -> {
            ctx.response().putHeader("content-type", "text/html").end("<h1>" + ctx.request().getParam("q") + "</h1>"); // BAD va
        });
        router.get("/vb").handler(ctx -> {
            ctx.response().putHeader("content-type", "application/json").end("{\"q\":\"" + ctx.request().getParam("q") + "\"}"); // SAFE vb
        });
        vertx.createHttpServer().requestHandler(router).listen(8080);
    }
}
''',
    },
    "o_kt": {
        "build.gradle.kts": "dependencies { implementation(\"io.ktor:ktor-server-core\") }\n",
        "src/main/kotlin/App.kt": r'''import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*

fun Application.module() {
    routing {
        get("/a") {
            val q = call.request.queryParameters["q"]
            call.respondText("<h1>$q</h1>", ContentType.Text.Html) // BAD a
        }
        get("/b") {
            val q = call.request.queryParameters["q"]
            call.respondText("hello $q") // SAFE b
        }
        get("/c") {
            call.respond(mapOf("q" to call.request.queryParameters["q"])) // SAFE c
        }
    }
}
''',
        "src/main/kotlin/Page.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class Page {
    @GetMapping("/ka")
    fun ka(@RequestParam q: String): String {
        return "<h1>$q</h1>" // BAD ka
    }

    @GetMapping("/kb")
    fun kb(@RequestParam q: String): String = "<h1>${q}</h1>" // BAD kb
}
''',
    },
    "o_go": {
        "go.mod": "module example.com/o\n\ngo 1.22\n",
        "main.go": r'''package main

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
)

func a(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>%s</h1>", r.URL.Query().Get("q")) // BAD a
}

func b(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	w.Write([]byte("<h1>" + q + "</h1>")) // BAD b
}

func c(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "<h1>"+r.FormValue("q")+"</h1>") // BAD c
}

func d(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"q": r.FormValue("q")}) // SAFE d
}

func e(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>%s</h1>", html.EscapeString(r.FormValue("q"))) // SAFE e
}

func f(w http.ResponseWriter, r *http.Request) {
	t := template.Must(template.New("x").Parse("<h1>{{.}}</h1>"))
	t.Execute(w, template.HTML(r.FormValue("q"))) // BAD f
}

func g(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "hello %s", r.FormValue("q")) // SAFE g
}

func h(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "bad value "+r.FormValue("q"), 400) // SAFE h
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/d", d)
	http.HandleFunc("/e", e)
	http.HandleFunc("/f", f)
	http.HandleFunc("/g", g)
	http.HandleFunc("/h", h)
	http.ListenAndServe(":8080", nil)
}
''',
    },
    "o_gogin": {
        "go.mod": "module example.com/g\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
        "main.go": r'''package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.GET("/a", func(c *gin.Context) {
		c.Data(200, "text/html; charset=utf-8", []byte("<h1>"+c.Query("q")+"</h1>")) // BAD a
	})
	r.GET("/b", func(c *gin.Context) {
		c.String(200, "hello "+c.Query("q")) // SAFE b
	})
	r.GET("/c", func(c *gin.Context) {
		c.JSON(200, gin.H{"q": c.Query("q")}) // SAFE c
	})
	r.GET("/d", func(c *gin.Context) {
		c.Header("Content-Type", "text/html")
		c.Writer.WriteString("<h1>" + c.Query("q") + "</h1>") // BAD d
	})
	r.GET("/e", func(c *gin.Context) {
		c.Header("Content-Type", "text/html")
		c.String(200, "<h1>"+c.Query("q")+"</h1>") // BAD e
	})
	r.Run()
}
''',
    },
    "o_goecho": {
        "go.mod": "module example.com/e\n\ngo 1.22\n\nrequire github.com/labstack/echo/v4 v4.11.0\n",
        "main.go": r'''package main

import "github.com/labstack/echo/v4"

func a(c echo.Context) error {
	return c.HTML(200, "<h1>"+c.QueryParam("q")+"</h1>") // BAD a
}

func b(c echo.Context) error {
	return c.String(200, "hello "+c.QueryParam("q")) // SAFE b
}

func d(c echo.Context) error {
	return c.JSON(200, map[string]string{"q": c.QueryParam("q")}) // SAFE d
}

func main() {
	e := echo.New()
	e.GET("/a", a)
	e.GET("/b", b)
	e.GET("/d", d)
	e.Start(":1323")
}
''',
    },
    "o_gofiber": {
        "go.mod": "module example.com/f\n\ngo 1.22\n\nrequire github.com/gofiber/fiber/v2 v2.50.0\n",
        "main.go": r'''package main

import "github.com/gofiber/fiber/v2"

func main() {
	app := fiber.New()
	app.Get("/a", func(c *fiber.Ctx) error {
		c.Set("Content-Type", "text/html")
		return c.SendString("<h1>" + c.Query("q") + "</h1>") // BAD a
	})
	app.Get("/b", func(c *fiber.Ctx) error {
		return c.SendString("hello " + c.Query("q")) // SAFE b
	})
	app.Get("/c", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"q": c.Query("q")}) // SAFE c
	})
	app.Get("/d", func(c *fiber.Ctx) error {
		return c.Type("html").SendString("<h1>" + c.Query("q") + "</h1>") // BAD d
	})
	app.Listen(":3000")
}
''',
    },
    "o_cs": {
        "O.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Controllers/PageController.cs": r'''using Microsoft.AspNetCore.Mvc;
using System.Net;

[Route("page")]
public class PageController : Controller
{
    [HttpGet("a")]
    public IActionResult A(string q)
    {
        return Content("<h1>" + q + "</h1>", "text/html"); // BAD a
    }

    [HttpGet("b")]
    public IActionResult B(string q)
    {
        return Content("hello " + q); // SAFE b
    }

    [HttpGet("c")]
    public async Task C(string q)
    {
        await Response.WriteAsync($"<h1>{q}</h1>"); // BAD c
    }

    [HttpGet("d")]
    public IActionResult D(string q)
    {
        return Ok(new { q }); // SAFE d
    }

    [HttpGet("e")]
    public IActionResult E(string q)
    {
        return Content("<h1>" + WebUtility.HtmlEncode(q) + "</h1>", "text/html"); // SAFE e
    }

    [HttpGet("f")]
    public IActionResult F(string q)
    {
        return new ContentResult { Content = "<h1>" + q + "</h1>", ContentType = "text/html" }; // BAD f
    }
}
''',
        "Program.cs": r'''var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/ma", (string q) =>
{
    return Results.Content("<h1>" + q + "</h1>", "text/html"); // BAD ma
});
app.MapGet("/mb", (string q) =>
{
    return Results.Text("hello " + q); // SAFE mb
});
app.MapGet("/mc", async (HttpContext context) =>
{
    context.Response.ContentType = "text/html";
    await context.Response.WriteAsync("<h1>" + context.Request.Query["q"] + "</h1>"); // BAD mc
});
app.MapGet("/md", (string q) =>
{
    return Results.Json(new { q }); // SAFE md
});
app.Run();
''',
        "Legacy/Find.aspx": r'''<%@ Page Language="C#" CodeBehind="Find.aspx.cs" Inherits="Find" %>
<form runat="server">
<asp:Literal ID="ResultLiteral" runat="server" />
<asp:Label ID="SafeLabel" runat="server" />
<asp:Label ID="Title1" runat="server" Text="" />
<asp:TextBox ID="Box" runat="server" />
<asp:Literal ID="Shown" runat="server" Mode="Encode" />
<div id="Area" runat="server"></div>
</form>
''',
        "Legacy/Find.aspx.cs": r'''using System;
using System.Web;
using System.Web.UI;

public partial class Find : Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        Response.Write("<h1>" + Request.QueryString["q"] + "</h1>"); // BAD wa
        ResultLiteral.Text = "<b>" + Request["name"] + "</b>"; // BAD wb
        SafeLabel.Text = HttpUtility.HtmlEncode(Request["memo"]); // SAFE wc
        Title1.Text = Request["title"]; // BAD wd
        Box.Text = Request["box"]; // SAFE we
        Shown.Text = Request["shown"]; // SAFE wf
        Area.InnerHtml = "<i>" + Request["area"] + "</i>"; // BAD wg
    }
}
''',
    },
    "o_rb": {
        "Gemfile": "gem 'rails'\n",
        "config/routes.rb": r'''Rails.application.routes.draw do
  get '/a', to: 'pages#a'
  get '/b', to: 'pages#b'
  get '/c', to: 'pages#c'
  get '/d', to: 'pages#d'
  get '/e', to: 'pages#e'
end
''',
        "app/controllers/pages_controller.rb": r'''class PagesController < ApplicationController
  def a
    render html: "<h1>#{params[:q]}</h1>".html_safe # BAD a
  end

  def b
    render plain: "hello #{params[:q]}" # SAFE b
  end

  def c
    render json: { q: params[:q] } # SAFE c
  end

  def d
    render html: "<h1>#{ERB::Util.html_escape(params[:q])}</h1>".html_safe # SAFE d
  end

  def e
    self.response_body = "<h1>#{params[:q]}</h1>" # BAD e
  end
end
''',
    },
    "o_sinatra": {
        "Gemfile": "gem 'sinatra'\n",
        "app.rb": r'''require 'sinatra'
require 'json'

get '/a' do
  "<h1>Hi #{params[:q]}</h1>" # BAD a
end

get '/b' do
  content_type :json
  { q: params[:q] }.to_json # SAFE b
end

get '/c' do
  q = params['q']
  html = "<h1>one</h1>"
  html << "<p>#{q}</p>" # BAD c
  html
end

get '/d' do
  "<h1>#{Rack::Utils.escape_html(params[:q])}</h1>" # SAFE d
end

get '/e' do
  content_type 'text/plain'
  "hello #{params[:q]}" # SAFE e
end

get '/f' do
  if params[:q].nil?
    "<h1>none</h1>"
  else
    "<h1>#{params[:q]}</h1>" # BAD f
  end
end
''',
        "web.rb": r'''require 'webrick'

server = WEBrick::HTTPServer.new(Port: 8000)
server.mount_proc '/w' do |req, res|
  res['Content-Type'] = 'text/html'
  res.body = "<h1>#{req.query['q']}</h1>" # BAD wa
end
server.start
''',
        "config.ru": r'''run lambda { |env|
  req = Rack::Request.new(env)
  [200, { 'Content-Type' => 'text/html' }, ["<h1>#{req.params['q']}</h1>"]]
}
''',
    },
    "o_php": {
        "a.php": r'''<?php
echo "<h1>" . $_GET['q'] . "</h1>"; // BAD a
''',
        "b.php": r'''<?php
exit("<h1>" . $_GET['q'] . "</h1>"); // BAD b
''',
        "c.php": r'''<?php
if (!isset($_GET['id'])) {
    die("no such page: " . $_GET['q']); // BAD c
}
''',
        "d.php": r'''<?php
printf("<h1>%s</h1>", $_GET['q']); // BAD d
''',
        "e.php": r'''<?php
header('Content-Type: application/json');
echo json_encode(['q' => $_GET['q']]); // SAFE e
''',
        "f.php": r'''<?php
echo '<h1>' . htmlspecialchars($_GET['q'], ENT_QUOTES) . '</h1>'; // SAFE f
''',
        "g.php": r'''<?php
$page = '<ul>';
$page .= '<li>one</li>';
$page .= '<li>' . $_POST['q'] . '</li>';
echo $page; // BAD g
''',
        "h.php": r'''<html>
<body>
<h1><?= $_GET['q'] ?></h1><!-- // BAD h -->
</body>
</html>
''',
        "i.php": r'''<?php
print "<h1>{$_REQUEST['q']}</h1>"; // BAD i
''',
        "j.php": r'''<?php
echo sprintf('<h1>%s</h1>', $_COOKIE['q']); // BAD j
''',
        "k.php": r'''<?php
header('Content-Type: text/plain');
echo 'hello ' . $_GET['q']; // SAFE k
''',
    },
    "o_laravel": {
        "composer.json": '{"require": {"laravel/framework": "^10.0"}}\n',
        "routes/web.php": r'''<?php
use App\Http\Controllers\PageController;
use Illuminate\Support\Facades\Route;

Route::get('/a', [PageController::class, 'a']);
Route::get('/b', [PageController::class, 'b']);
Route::get('/c', [PageController::class, 'c']);
Route::get('/d', [PageController::class, 'd']);
Route::get('/e', [PageController::class, 'e']);
''',
        "app/Http/Controllers/PageController.php": r'''<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class PageController extends Controller
{
    public function a(Request $request)
    {
        return response("<h1>" . $request->input('q') . "</h1>"); // BAD a
    }

    public function b(Request $request)
    {
        return "<h1>" . $request->input('q') . "</h1>"; // BAD b
    }

    public function c(Request $request)
    {
        return response()->json(['q' => $request->input('q')]); // SAFE c
    }

    public function d(Request $request)
    {
        return response("hello " . $request->input('q'))->header('Content-Type', 'text/plain'); // SAFE d
    }

    public function e(Request $request)
    {
        return "<h1>" . e($request->input('q')) . "</h1>"; // SAFE e
    }
}
''',
    },
    "o_slim": {
        "composer.json": '{"require": {"slim/slim": "^4.0"}}\n',
        "public/index.php": r'''<?php
use Psr\Http\Message\ResponseInterface as Response;
use Psr\Http\Message\ServerRequestInterface as Request;
use Slim\Factory\AppFactory;

$app = AppFactory::create();

$app->get('/a', function (Request $request, Response $response) {
    $q = $request->getQueryParams()['q'];
    $response->getBody()->write("<h1>" . $q . "</h1>"); // BAD a
    return $response;
});

$app->get('/b', function (Request $request, Response $response) {
    $q = $request->getQueryParams()['q'];
    $response->getBody()->write(json_encode(['q' => $q])); // SAFE b
    return $response->withHeader('Content-Type', 'application/json');
});

$app->run();
''',
    },
    "o_ci4": {
        "composer.json": '{"require": {"codeigniter4/framework": "^4.0"}}\n',
        "app/Config/Routes.php": r'''<?php
$routes->get('a', 'Page::a');
$routes->get('b', 'Page::b');
$routes->get('c', 'Page::c');
''',
        "app/Controllers/Page.php": r'''<?php
namespace App\Controllers;

class Page extends BaseController
{
    public function a()
    {
        return "<h1>" . $this->request->getGet('q') . "</h1>"; // BAD a
    }

    public function b()
    {
        return $this->response->setBody("<h1>" . $this->request->getGet('q') . "</h1>"); // BAD b
    }

    public function c()
    {
        return $this->response->setJSON(['q' => $this->request->getGet('q')]); // SAFE c
    }
}
''',
    },
    "o_opencart": {
        "catalog/controller/product/find.php": r'''<?php
class ControllerProductFind extends Controller {
    public function index() {
        $data['q'] = $this->request->get['q'];
        $this->response->setOutput($this->load->view('product/find', $data)); // SAFE a
    }

    public function raw() {
        $this->response->setOutput('<h1>' . $this->request->get['q'] . '</h1>'); // BAD b
    }
}
''',
    },
    "o_symfony": {
        "composer.json": '{"require": {"symfony/framework-bundle": "^6.0"}}\n',
        "src/Controller/PageController.php": r'''<?php
namespace App\Controller;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

class PageController
{
    #[Route('/a')]
    public function a(Request $request): Response
    {
        return new Response('<h1>' . $request->query->get('q') . '</h1>'); // BAD a
    }

    #[Route('/b')]
    public function b(Request $request): Response
    {
        return new JsonResponse(['q' => $request->query->get('q')]); // SAFE b
    }

    #[Route('/c')]
    public function c(Request $request): Response
    {
        $response = new Response();
        $response->setContent('<h1>' . $request->query->get('q') . '</h1>'); // BAD c
        return $response;
    }
}
''',
    },
}
