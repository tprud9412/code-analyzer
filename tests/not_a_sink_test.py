"""이름만 닮은 자리를 위험한 자리로 읽지 않는가. 진짜는 그대로 남는가 (analyzer/code/sinks.py, respbody.py, libs.py, common.py).

  · 파일로 내려받게 하는 응답(streamDownload)에 쓰는 echo 는 화면에 그려지지 않는다
  · 묶음에서 꺼내는 get(cache.get(key) · clientsById.get(id))은 다른 서버로 보내는 요청이 아니다
  · SQL 라이브러리만 쓰는 저장소의 findOne({ where }) 에는 몽고 연산자가 통하지 않는다
  · 쿠키의 경로 · 도메인 · 보안 속성을 요청에서 정하는 것은 응답 헤더 조작이 아니고, new URL(x).getHost() 처럼 나눠 읽기만 하는 것은 요청을 보내는 것이 아니다
  · call_user_func_array([$stmt, 'bind_param'], $args) 처럼 부르는 메서드가 정해진 것은 밖에서 고르는 코드가 아니다
  · res.send 에 넘긴 객체 · 목록은 JSON 이 되고, 화면 폴더에 넣어 둔 라이브러리 사본은 서비스 코드가 아니다
  · 편집기가 만들어 둔 도움 파일(_ide_helper.php)은 서비스 코드가 아니다
  · 쇼핑몰 틀의 DB 함수(Db::getInstance()->executeS · fetchRow)에 이어 붙인 글은 잡고, 숫자로 바꾼 값 · 따옴표 안의 pSQL · 값을 따로 넘기는 execute([$x]) 는 두지 않는다
  · S3 에 보내는 명령(s3.send(new PutObjectCommand({ … })))은 글로 묻는 것이 아니고, 글로 묻는 명령(ExecuteStatementCommand)은 그대로 잡는다
  · 201 · 202 로 답하며 알려 주는 Location 은 브라우저가 따라가지 않고, db.get(`pad:${id}`) 의 글은 SQL 이 아니라 열쇠고, Go 의 path.Clean 은 그 값으로 파일을 열 때만 문제고, yaml.Unmarshal 은 정해진 형에만 담는다
표본은 이 시험을 위해 지어낸 것이다.

  python tests/not_a_sink_test.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.stdout.reconfigure(encoding="utf-8")
USERS = """const express = require('express');
const { User } = require('./models');
const app = express();
app.use(express.json());
app.post('/find', async (req, res) => { res.json(await User.findOne(%s)); });
app.listen(3000);
"""
SRC = {
    "shop": {"composer.json": '{"require": {"laravel/framework": "^10.0"}}', "routes/web.php": """<?php
use App\\Http\\Controllers\\DocController;
Route::get('/doc/{id}/pdf', [DocController::class, 'pdf']);
Route::get('/doc/{id}/raw', [DocController::class, 'raw']);
Route::get('/doc/{id}/page', [DocController::class, 'page']);
Route::get('/doc/open', [DocController::class, 'open']);
Route::get('/doc/hook', [DocController::class, 'hook']);
Route::get('/doc/clients', [DocController::class, 'clients']);
Route::get('/doc/shout', [DocController::class, 'shout']);
""", "_ide_helper.php": "<?php\nnamespace { class Helper { public static function show() { echo $_GET['x']; system($_GET['y']); } } }\n",
             "app/Http/Controllers/DocController.php": """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Http;
class DocController extends Controller {
    public function pdf(Request $request, $id) {
        $body = $request->input('body');
        return response()->streamDownload(function () use ($body) {
            echo $body;                                      // ok
        }, 'doc.pdf');
    }
    public function raw(Request $request, $id) {
        $body = $request->input('body');
        return response()->stream(function () use ($body) { echo $body; }, 200, ['Content-Type' => 'application/pdf']);          // ok
    }
    public function page(Request $request, $id) {
        $body = $request->input('body');
        return response()->stream(function () use ($body) { echo $body; }, 200, ['Content-Type' => 'text/html']);          // XSS
    }
    public function open(Request $request) {
        return response()->download($request->input('path'));          // PATH
    }
    public function hook(Request $request) {
        return Http::timeout(5)->get($request->input('url'));          // SSRF
    }
    public function clients(Request $request) {
        return $this->client_repo->get($request->input('q'));          // ok
    }
    public function shout(Request $request) {
        echo $request->input('body');          // XSS
    }
}
"""},
    "maps": {"package.json": '{"name":"maps","dependencies":{"express":"4.19.2","axios":"1.7.0"}}', "index.js": """const express = require('express');
const requests = require('axios');
const { RequestCache } = require('./cache');
const app = express();
const clientsById = new Map();
class Desk { constructor(requestCache) { this.requestCache = requestCache; } async seat(key) { return this.requestCache.get(key, 'seat'); } }
const desk = new Desk(new RequestCache());
app.get('/seat', async (req, res) => { res.json(await desk.seat(req.query.key)); });
app.get('/client', (req, res) => { res.json(clientsById.get(req.query.id)); });          // ok
app.get('/fetch', async (req, res) => { const r = await requests.get(req.query.url); res.json(r.status); });          // SSRF
app.listen(3000);
""", "cache.js": "class RequestCache { get(ctx, key) { return this[key]; } }\nmodule.exports = { RequestCache };\n"},
    "sqlonly": {"package.json": '{"name":"sqlonly","dependencies":{"express":"4.19.2","sequelize":"^6.37.0"}}', "index.js": USERS % "{ where: { email: req.body.email } }", "models.js": "const { Sequelize } = require('sequelize');\nexports.User = new Sequelize(process.env.DB).define('user', {});\n"},
    "oldsql": {"package.json": '{"name":"oldsql","dependencies":{"express":"4.19.2","sequelize":"^4.44.0"}}', "index.js": USERS % "{ where: { email: req.body.email } }", "models.js": "const Sequelize = require('sequelize');\nexports.User = new Sequelize(process.env.DB).define('user', {});\n"},
    "mongo": {"package.json": '{"name":"mongo","dependencies":{"express":"4.19.2","mongoose":"^8.0.0"}}', "index.js": USERS % "{ email: req.body.email }", "models.js": "const mongoose = require('mongoose');\nexports.User = mongoose.model('User', new mongoose.Schema({ email: String, password: String }));\n"},
}
SRC["presta"] = {"modules/pay/pay.php": """<?php
class Pay extends PaymentModule
{
}
""", "modules/pay/controllers/front/rows.php": """<?php
class PayRowsModuleFrontController extends ModuleFrontController
{
    public function postProcess()
    {
        $id = Tools::getValue('id');
        $a = Db::getInstance()->executeS('SELECT * FROM ps_pay WHERE id_order = ' . $id);          // SQLI
        $b = Db::getInstance()->getRow("SELECT * FROM ps_pay WHERE token = '" . pSQL(Tools::getValue('token')) . "'");          // ok
        $c = Db::getInstance()->getValue('SELECT amount FROM ps_pay WHERE id_pay = ' . (int) $id);          // ok
        $d = Db::getInstance(_PS_USE_SQL_SLAVE_)->getValue('SELECT amount FROM ps_pay WHERE id_pay = ' . pSQL($id));          // SQLI
        Db::getInstance()->execute('DELETE FROM ps_pay WHERE name = "' . Tools::getValue('name') . '"');          // SQLI
    }
}
"""}
SRC["zend"] = {"report.php": """<?php
$name = $_GET['name'];
$row = $connection->fetchRow("SELECT * FROM t WHERE name = '$name'");          // SQLI
$all = $connection->fetchPairs('SELECT id, name FROM t WHERE name = ?', [$name]);          // ok
$st = $connection->prepare('SELECT * FROM t WHERE name = ?');
$st->execute([$_GET['name']]);          // ok
$old = $db->fetchAssoc($st);          // ok
"""}
SRC["callback"] = {"composer.json": '{"require": {"laravel/framework": "^10.0"}}', "routes/web.php": """<?php
use App\\Http\\Controllers\\FindController;
Route::get('/find/a', [FindController::class, 'a']);
Route::get('/find/b', [FindController::class, 'b']);
Route::get('/find/c', [FindController::class, 'c']);
Route::get('/find/d', [FindController::class, 'd']);
Route::get('/find/e', [FindController::class, 'e']);
""", "app/Http/Controllers/FindController.php": """<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
class FindController extends Controller {
    private function prep($sql) { return $this->cache[$sql] = $this->db->prepare($sql); }          // SQLI
    public function a(Request $request) {
        $stmt = $this->prep("select * from boats where name = ? /* " . $request->input('q') . " */");
        call_user_func_array(array ($stmt, "bind_param" ), $request->input('v'));          // ok
    }
    public function b(Request $request) { return call_user_func([$this, 'show'], $request->input('q')); }          // ok
    public function c(Request $request) { return call_user_func([$this, $request->input('act')]); }          // CODE
    public function d(Request $request) {
        $cls = $request->input('cls');
        return call_user_func([$cls, 'run']);          // CODE
    }
    public function e(Request $request) { return call_user_func_array($request->input('fn'), [1]); }          // CODE
}
"""}
SRC["cookie"] = {"src/main/java/app/CookieServlet.java": """package app;

import java.io.IOException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.*;

@WebServlet("/cookie")
public class CookieServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Cookie seen = new Cookie("seen", "yes");
        seen.setPath(request.getRequestURI());
        seen.setSecure(request.isSecure());
        seen.setDomain(new java.net.URL(request.getRequestURL().toString()).getHost());
        response.addCookie(seen);          // ok
        response.setContentType("text/html");
        response.getWriter().println("cookie: " + seen.getName() + " = " + seen.getValue());          // ok
    }

    @Override
    protected void doPut(HttpServletRequest request, HttpServletResponse response) throws IOException {
        java.net.URL page = new java.net.URL(request.getParameter("page"));          // ok
        if (!"shop.example.com".equals(page.getHost())) {
            response.sendError(400);
            return;
        }
        java.net.URL file = new java.net.URL(request.getParameter("file"));          // SSRF
        file.openStream().close();
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Cookie last = new Cookie("last", "none");
        last.setPath("/");
        last.setValue(request.getParameter("item"));
        response.addCookie(last);          // HEADER
        response.setContentType("text/html");
        response.getWriter().println("cookie: " + last.getName() + " = " + last.getValue());          // XSS
    }
}
"""}
SRC["reply"] = {"package.json": '{"name":"reply","dependencies":{"express":"4.19.2"}}', "index.js": """const express = require('express');
const app = express();
app.get('/me', (req, res) => {
  const out = {};
  out['User'] = req.query.name;
  out['Page'] = req.query.page;
  res.send(out);          // ok
});
app.get('/list', (req, res) => {
  const all = [];
  all.push(req.query.name);
  res.send(all);          // ok
});
app.get('/page', (req, res) => {
  let html = '';
  html += '<p>' + req.query.name + '</p>';          // XSS
  res.send(html);          // XSS
});
app.listen(3000);
""", "public/js/gridview.js": """/*!
 * GridView v2.4.1 (https://example.org/gridview)
 * Copyright 2014 GridView authors
 * Licensed under the MIT license
 */
$('#grid').html(location.hash.slice(1));
""", "public/js/shop.js": """/*
 * shop.js 1.2 - 상품 화면
 * Copyright 2024 Shop Inc. All rights reserved.
 */
$('#name').html(location.hash.slice(1));          // XSS
"""}
SRC["made"] = {"go.mod": "module made\ngo 1.22\nrequire gopkg.in/yaml.v3 v3.0.1\n", "main.go": """package main

import (
	"io"
	"net/http"
	"os"
	"path"
	"time"

	"gopkg.in/yaml.v3"
)

type note struct{ Title string }

func add(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", "/notes/"+r.FormValue("name"))          // ok
	w.WriteHeader(http.StatusCreated)
}

func move(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("next"))          // REDIRECT
	w.WriteHeader(http.StatusFound)
}

func both(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Location", r.FormValue("next"))          // REDIRECT
	if r.Method == "POST" {
		w.WriteHeader(201)
		return
	}
	w.WriteHeader(303)
}

func read(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	var n note
	yaml.Unmarshal(b, &n)          // ok
}

func tidy(w http.ResponseWriter, r *http.Request) {
	at := path.Clean(path.Join("docs", r.FormValue("at")))          // ok
	if at == "docs/index" {
		w.WriteHeader(204)
	}
}

func page(w http.ResponseWriter, r *http.Request) {
	name := path.Join("/srv/www", path.Clean("/"+r.URL.Path))          // PATH
	full := name + ".html"          // 윈도우에서는 path 가 역슬래시를 모른다. 앞에 "/" 를 붙인 것은 리눅스에서 안전하다
	http.ServeContent(w, r, name, time.Now(), openDoc(full))
}

func openDoc(at string) *os.File {
	f, _ := os.Open(at)          // ok
	return f
}

func main() {
	http.HandleFunc("/tidy", tidy)
	http.HandleFunc("/page", page)
	http.HandleFunc("/add", add)
	http.HandleFunc("/move", move)
	http.HandleFunc("/both", both)
	http.HandleFunc("/read", read)
	http.ListenAndServe(":80", nil)
}
"""}
SRC["keys"] = {"package.json": '{"name":"keys","dependencies":{"express":"4.19.2","sqlite3":"5.1.7","ueberdb2":"5.0.0"}}', "index.js": """const express = require('express');
const db = require('./db');
const app = express();
app.get('/pad', async (req, res) => { res.json(await db.get(`pad:${req.query.id}`)); });          // ok
app.get('/row', (req, res) => { db.get(`SELECT * FROM pads WHERE id = '${req.query.id}'`, (e, row) => res.json(row)); });          // SQLI
app.listen(3000);
""", "db.js": "const sqlite3 = require('sqlite3');\nmodule.exports = new sqlite3.Database('x.db');\n"}
SRC["cloud"] = {"package.json": '{"name":"cloud","dependencies":{"express":"4.19.2","@aws-sdk/client-s3":"3.600.0","@aws-sdk/client-dynamodb":"3.600.0"}}', "src/store.ts": """import { S3Client, HeadObjectCommand, CopyObjectCommand } from '@aws-sdk/client-s3';
import { DynamoDBClient, ExecuteStatementCommand } from '@aws-sdk/client-dynamodb';

export class Store {
  files: S3Client;
  table: DynamoDBClient;
  constructor() {
    this.files = new S3Client({});
    this.table = new DynamoDBClient({});
  }
  async size(name: string) {
    const command = new HeadObjectCommand({ Bucket: 'files', Key: `u/${name}` });
    return await this.files.send(command);          // ok
  }
  async copy(from: string, to: string) {
    return await this.files.send(new CopyObjectCommand({ Bucket: 'files', CopySource: `files/${from}`, Key: `u/${to}` }) as never);          // ok
  }
  async orders(city: string) {
    return await this.table.send(new ExecuteStatementCommand({ Statement: `SELECT * FROM orders WHERE city = '${city}'` }));          // SQLI
  }
}
export const store = new Store();
""", "src/index.ts": """import express from 'express';
import { store } from './store';
const app = express();
app.get('/size', async (req, res) => { res.json(await store.size(String(req.query.name))); });
app.post('/copy', async (req, res) => { res.json(await store.copy(String(req.query.from), String(req.query.to))); });
app.get('/orders', async (req, res) => { res.json(await store.orders(String(req.query.city))); });
app.listen(3000);
"""}
NOSQL = {"sqlonly": 0, "oldsql": 1, "mongo": 1}
KINDS = {"XSS", "PATH", "SSRF", "CMDI", "NOSQLI", "SQLI", "HEADER", "CODE", "REDIRECT", "DESER"}


def main() -> int:
    td, want = tmpdir.make("ca_quiet_"), set()
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            want |= {(name, rel, n, kind) for n, line in enumerate(text.splitlines(), 1) for kind in KINDS if line.endswith("// " + kind)}
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = [c for f in ("candidates.json", "candidates_low.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c.get("cat") in KINDS]
    got = {(c["repo"], c["file"], at["line"], c["cat"]) for c in rows if c["cat"] != "NOSQLI" for at in (c, *(c.get("also") or ()))}
    bad = [f"못 찾음 {k}" for k in sorted(want - got)] + [f"헛것 {k}" for k in sorted(got - want)]
    bad += [f"{repo}: 몽고 연산자 후보 {n}건 (맞는 답 {'있음' if some else '없음'})" for repo, some in NOSQL.items() if bool(n := sum(c["repo"] == repo and c["cat"] == "NOSQLI" for c in rows)) != bool(some)]
    drop = [json.loads(x) for x in (td / "o" / "dropped.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
    for repo, word in (("shop", "내려받"), ("sqlonly", "SQL 라이브러리")):
        if not any(d.get("repo") == repo and word in (d.get("reason") or "") for d in drop):
            bad.append(f"{repo}: 뺀 까닭이 기록에 없다 ({word}): {[d.get('reason') for d in drop if d.get('repo') == repo][:4]}")
    print("\n".join(bad))
    print(f"이름만 닮은 자리: 진짜 {len(want) + 2}곳을 남기고 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
