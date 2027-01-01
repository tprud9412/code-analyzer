"""막는 코드의 여러 모양. RUN:유형 은 아무 글이나 닿는 줄, NOT:유형 은 막힌 값만 닿는 줄 (모두 지어낸 코드다).

mixed: 따옴표를 바꿔 적기 · 샌드박스 템플릿 · 안쪽으로 못 가게 하는 통로 · 이름 꼴 확인 · C 의 길이와 빗금 확인
hosts · lookups: 이름을 풀어 나온 주소를 모두 확인하기 (도우미 · 묶음 · 라이브러리)
ends: 확장자와 마지막 조각만 쓰기 · built: 만든 경로를 확인한 뒤에 쓰기 · 우리 도메인 안의 지역 이름
inside · lures: 폴더 밖으로 나갔는지 보는 여러 방법 (.. 을 풀지 않고 앞부분만 보면 막지 못한다)
given · nested · later · traps: 값을 보냈을 때만 확인하기 · 갈래 안에서 확인하고 돌려보내기 · 확인한 뒤에 다른 값을 넣기
orm: 데이터베이스 세션과 요청 세션 (둘 다 이름이 session 이다)
glued: 정해진 글 뒤에 이어 붙이기 (+= · .=) · 확인한 뒤에 이어 붙이기
trials: 시험 코드만 확인 없이 부르는 길
moves · moves2: 옮겨 적을 자리(둘째 인자)를 보낸 쪽이 고르기
bits: 확장자 · 첫 낱말 · 앞 글자처럼 일부만 본 확인은 전체를 확인한 것이 아니다 · 확인에 걸려서 가는 catch · except · finally
fell: 그 갈래를 나머지 언어로 · exts: 확장자를 꺼내는 여러 적기 · allow: 확장자만 보는 확인 함수(allowed_file)와 확장자만 이어 붙인 새 이름
"""

SRC = {
    'mixed': {
        'db.py': """import os
import pathlib
import sqlite3
import tempfile

import jwt
from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("a.db")


def quoted(value):
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def halfway(value):
    return "'" + str(value) + "'"


def doubled(value):
    return value.replace("'", "''")


@app.get("/q1")
def q1():
    return str(db.execute("SELECT * FROM t WHERE a = " + quoted(request.args["a"])).fetchall()) # NOT:SQLI db_py1


@app.get("/q2")
def q2():
    return str(db.execute("SELECT * FROM t WHERE a = " + halfway(request.args["a"])).fetchall()) # RUN:SQLI db_py2


@app.get("/q3")
def q3():
    return str(db.execute(f"SELECT * FROM t WHERE a = '{doubled(request.args['a'])}'").fetchall()) # NOT:SQLI db_py3


@app.get("/q4")
def q4():
    return str(db.execute(f"SELECT * FROM t WHERE a = {doubled(request.args['a'])}").fetchall()) # RUN:SQLI db_py4


@app.post("/f1")
def f1():
    ext = "".join(pathlib.Path(request.files["f"].filename).suffixes)
    with open(os.path.join("/data", "x" + ext), "wb") as out: # NOT:PATH db_py5
        out.write(b"")
    return "ok"


@app.post("/f2")
def f2():
    ext = request.files["f"].filename.split(".", 1)[1]
    with open(os.path.join("/data", "x." + ext), "wb") as out: # RUN:PATH db_py6
        out.write(b"")
    return "ok"


@app.get("/j1")
def j1():
    got = jwt.decode(request.args["token"], os.environ["KEY"], algorithms=["HS256"])
    with open(got["path"]) as f: # RUN:PATH db_py7
        return f.read()


@app.get("/j2")
def j2():
    got = jwt.decode(request.args["token"], options={"verify_signature": False})
    with open(got["path"]) as f: # RUN:PATH db_py8
        return f.read()


@app.get("/q5")
def q5():
    name = doubled(request.args["a"])
    return str(db.execute("SELECT * FROM t WHERE a LIKE '%%%s%%' AND b = 1" % name).fetchall()) # NOT:SQLI db_py9


@app.get("/q6")
def q6():
    name = doubled(request.args["a"])
    return str(db.execute("SELECT * FROM t WHERE b = 1 ORDER BY %s" % name).fetchall()) # RUN:SQLI db_py10


@app.get("/q7")
def q7():
    name = request.args["a"].replace("'", "''")
    sql = f"SELECT * FROM t WHERE a = '{name}' AND b = 'x'"
    return str(db.execute(sql).fetchall()) # NOT:SQLI db_py11


@app.get("/q8")
def q8():
    name = request.args["a"].replace("'", "''").replace("''", "'")
    sql = f"SELECT * FROM t WHERE a = '{name}' AND b = 'x'"
    return str(db.execute(sql).fetchall()) # RUN:SQLI db_py12
""",
        'go/go.mod': """module example.com/sample
go 1.22
""",
        'go/main.go': """package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func one(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Query().Get("p"), "/")
	if strings.IndexByte(p, 0) >= 0 || (p != "" && !filepath.IsLocal(p)) {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(filepath.Join("/srv", p)) // NOT:PATH main_go1
	w.Write(b)
}

func two(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Query().Get("p"), "/")
	if p == "" || filepath.IsLocal(p) {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(filepath.Join("/srv", p)) // RUN:PATH main_go2
	w.Write(b)
}

func three(w http.ResponseWriter, r *http.Request) {
	full := r.URL.Query().Get("p")
	p := strings.TrimPrefix(full, "/")
	if !filepath.IsLocal(p) {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(filepath.Join("/srv", full)) // NOT:PATH main_go3
	w.Write(b)
}

func four(w http.ResponseWriter, r *http.Request) {
	full := r.URL.Query().Get("p")
	p := filepath.Base(full)
	if !filepath.IsLocal(p) {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(filepath.Join("/srv", full)) // RUN:PATH main_go4
	w.Write(b)
}

func main() {
	http.HandleFunc("/one", one)
	http.HandleFunc("/two", two)
	http.HandleFunc("/three", three)
	http.HandleFunc("/four", four)
	http.HandleFunc("/seven", seven)
	http.HandleFunc("/eight", eight)
	http.ListenAndServe(":8080", nil)
}

func seven(w http.ResponseWriter, r *http.Request) {
	pathname := r.URL.Path
	local := filepath.FromSlash(strings.TrimPrefix(pathname, "/"))
	if strings.IndexByte(local, 0) >= 0 || (local != "" && !filepath.IsLocal(local)) {
		http.Error(w, "bad", 400)
		return
	}
	name := filepath.Join("/srv", local)
	b, err := os.ReadFile(name) // NOT:PATH main_go5
	if err != nil {
		pathname = strings.TrimSuffix(pathname, "/") + "/index.html"
		name = filepath.Join("/srv", pathname)
		b, _ = os.ReadFile(name) // NOT:PATH main_go6
	}
	w.Write(b)
}

func eight(w http.ResponseWriter, r *http.Request) {
	pathname := r.URL.Path
	local := strings.TrimPrefix(pathname, "/")
	if local != "" || !filepath.IsLocal(local) {
		log.Println("odd")
	}
	b, _ := os.ReadFile(filepath.Join("/srv", local)) // RUN:PATH main_go7
	w.Write(b)
}
""",
        'gqlc.py': """from flask import Flask, request
from gql import Client, gql
from gql.transport.aiohttp import AIOHTTPTransport
from sqlalchemy.orm import Session

app = Flask(__name__)


@app.post("/g1")
async def g1():
    document = gql(request.json["q"])
    async with Client(transport=AIOHTTPTransport(url="https://api.example.com/graphql")) as session:
        return await session.execute(document, variable_values={}) # NOT:SQLI gqlc_py1


@app.post("/g2")
def g2(engine):
    q = request.json["q"]
    with Session(engine) as session:
        return str(session.execute(q)) # RUN:SQLI gqlc_py2
""",
        'native/copy.c': """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *one(int argc, char **argv) {
    static char area[64];
    char *input = argv[1];
    if (strlen(input) >= 64)
        return NULL;
    strcpy(area, input); // NOT:MEMORY copy_c1
    return area;
}

char *two(int argc, char **argv) {
    static char area[64];
    char *input = argv[1];
    if (strlen(input) >= 640)
        return NULL;
    strcpy(area, input); // RUN:MEMORY copy_c2
    return area;
}

char *three(int argc, char **argv) {
    static char area[64];
    char *input = argv[1];
    if (strlen(input) >= sizeof(area))
        return NULL;
    strcpy(area, input); // NOT:MEMORY copy_c3
    return area;
}

void four(int argc, char **argv) {
    char path[4096];
    const char *name = argv[1];
    if (strcmp(name, "..") == 0 || strchr(name, '/')) {
        fprintf(stderr, "bad name\\n");
        exit(1);
    }
    snprintf(path, sizeof(path), "/srv/%s", name);
    FILE *f = fopen(path, "r"); // NOT:PATH copy_c4
    if (f) fclose(f);
}

void five(int argc, char **argv) {
    char path[4096];
    const char *name = argv[1];
    if (strcmp(name, "..") == 0) {
        exit(1);
    }
    snprintf(path, sizeof(path), "/srv/%s", name);
    FILE *f = fopen(path, "r"); // RUN:PATH copy_c5
    if (f) fclose(f);
}

int main(int argc, char **argv) {
    one(argc, argv);
    two(argc, argv);
    three(argc, argv);
    four(argc, argv);
    five(argc, argv);
    return 0;
}
""",
        'native/tree.c': """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(int code, const char *msg) {
    fprintf(stderr, "%s\\n", msg);
    exit(code);
}

static void expand(char *path) {
    FILE *f = fopen(path, "w"); // NOT:PATH tree_c1
    if (f) fclose(f);
}

static void expand_raw(char *path) {
    FILE *f = fopen(path, "w"); // RUN:PATH tree_c2
    if (f) fclose(f);
}

int main(int argc, char **argv) {
    char newpath[4096] = "/srv/";
    size_t at = strlen(newpath);
    strncat(newpath, argv[1], sizeof(newpath) - at - 1);
    {
        const char *name = newpath + at;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || strchr(name, '/') != NULL) {
            die(1, "bad filename");
        }
    }
    expand(newpath);

    char other[4096] = "/srv/";
    strncat(other, argv[2], sizeof(other) - 6);
    {
        const char *name = other + 5;
        if (strcmp(name, "..") == 0) {
            die(1, "bad filename");
        }
    }
    expand_raw(other);
    return 0;
}
""",
        'package.json': """{"name": "sample", "dependencies": {"express": "4", "ipaddr.js": "2", "request-filtering-agent": "2", "ssrf-req-filter": "1"}}
""",
        'php/Embed.php': """<?php
namespace App\\Controller;

use Symfony\\Component\\HttpClient\\NoPrivateNetworkHttpClient;
use Symfony\\Component\\HttpFoundation\\Request;
use Symfony\\Component\\Routing\\Annotation\\Route;
use Symfony\\Contracts\\HttpClient\\HttpClientInterface;

class EmbedController
{
    public function __construct(private HttpClientInterface $httpClient)
    {
    }

    #[Route('/e1')]
    public function one(Request $request)
    {
        $url = $request->query->get('url');
        $client = new NoPrivateNetworkHttpClient($this->httpClient);
        return $client->request('GET', $url)->getContent(); // NOT:SSRF Embed_php1
    }

    #[Route('/e2')]
    public function two(Request $request)
    {
        $url = $request->query->get('url');
        return $this->httpClient->request('GET', $url)->getContent(); // RUN:SSRF Embed_php2
    }
}
""",
        'shop/tests.py': """import subprocess
from django.test import TestCase


class ShopTests(TestCase):
    def test_run(self):
        name = self.client.get("/x").content
        subprocess.run("ls " + name, shell=True) # NOT:CMDI tests_py1
""",
        'src/app.js': """const express = require('express');
const fs = require('fs');
const { assertPublicHost, noteHost } = require('./guards');
const { useAgent } = require('request-filtering-agent');
const ssrfFilter = require('ssrf-req-filter');
const axios = require('axios');
const fetch = require('node-fetch');
const app = express();
app.use(express.json());

app.get('/h1', async (req, res) => {
  const url = new URL(req.query.u);
  await assertPublicHost(url.hostname);
  const r = await fetch(url.toString()); // NOT:SSRF app_js1
  res.json(await r.json());
});

app.get('/h2', async (req, res) => {
  const url = new URL(req.query.u);
  await noteHost(url.hostname);
  const r = await fetch(url.toString()); // RUN:SSRF app_js2
  res.json(await r.json());
});

app.get('/h3', async (req, res) => {
  const r = await fetch(req.query.u, { agent: useAgent(req.query.u) }); // NOT:SSRF app_js3
  res.json(await r.json());
});

app.get('/h4', async (req, res) => {
  const r = await axios.get(req.query.u, { httpAgent: ssrfFilter(req.query.u), httpsAgent: ssrfFilter(req.query.u) }); // NOT:SSRF app_js4
  res.json(r.data);
});

app.get('/h5', async (req, res) => {
  const r = await axios.get(req.query.u, { timeout: 1000 }); // RUN:SSRF app_js5
  res.json(r.data);
});

app.post('/p1', (req, res) => {
  const box = Object.create(null);
  for (const [k, v] of Object.entries(req.body)) {
    box[k] = box[k] || {};
    box[k][v.name] = v.value; // NOT:PROTO app_js6
  }
  res.json(box);
});

app.post('/p2', (req, res) => {
  const box = {};
  for (const [k, v] of Object.entries(req.body)) {
    box[k] = box[k] || {};
    box[k][v.name] = v.value; // RUN:PROTO app_js7
  }
  res.json(box);
});

const NAME = /^(?:@[a-z0-9][a-z0-9._-]*\\/)?[a-z0-9][a-z0-9._-]*$/i;
app.post('/r1', async (req, res) => {
  const mods = await Promise.all(req.body.names.map((name) => {
    if (name.includes(':') || name.startsWith('.') || name.startsWith('/') || !/^[a-z0-9][a-z0-9_-]*$/i.test(name)) {
      throw new Error('bad name');
    }
    return import(name); // NOT:REFLECT app_js8
  }));
  res.json(mods.length);
});

app.post('/r2', async (req, res) => {
  const mods = await Promise.all(req.body.names.map((name) => {
    if (name.startsWith('/')) {
      throw new Error('bad name');
    }
    return import(name); // RUN:REFLECT app_js9
  }));
  res.json(mods.length);
});

function escapeText(value) {
  return value.replace(/\\\\/g, '\\\\\\\\').replace(/"/g, '\\\\"');
}

function escapeHalf(value) {
  return value.replace(/"/g, '\\\\"');
}

app.get('/n1', async (req, res) => {
  const r = await db.collection('t').find({ $where: `this.name == "${escapeText(req.query.n)}"` }).toArray(); // NOT:NOSQLI app_js10
  res.json(r);
});

app.get('/n2', async (req, res) => {
  const r = await db.collection('t').find({ $where: `this.name == "${escapeHalf(req.query.n)}"` }).toArray(); // RUN:NOSQLI app_js11
  res.json(r);
});

app.get('/n3', async (req, res) => {
  const r = await db.collection('t').find({ $where: `this.age == ${escapeText(req.query.n)}` }).toArray(); // RUN:NOSQLI app_js12
  res.json(r);
});

app.get('/n4', async (req, res) => {
  const names = req.query.n.split(',').map(escapeText);
  const r = await db.collection('t').find({ $where: `["${names.join('", "')}"].includes(this.name)` }).toArray(); // NOT:NOSQLI app_js13
  res.json(r);
});

app.get('/n5', async (req, res) => {
  const names = req.query.n.split(',').map(escapeHalf);
  const r = await db.collection('t').find({ $where: `["${names.join('", "')}"].includes(this.name)` }).toArray(); // RUN:NOSQLI app_js14
  res.json(r);
});

app.get('/n6', async (req, res) => {
  const n = escapeText(req.query.n);
  const r = await db.collection('t').find({ $where: `this.name == '${n}'` }).toArray(); // RUN:NOSQLI app_js15
  res.json(r);
});

app.post('/p3', (req, res) => {
  const box = Object.create(null);
  for (const v of req.body.list) {
    box[v.a] = box[v.a] || {};
    box[v.a][v.b][v.c] = v.value; // RUN:PROTO app_js16
  }
  res.json(box);
});

class Store {
  constructor() {
    this.rows = Object.create(null);
    this.open = {};
  }

  put(body) {
    this.rows[body.a][body.b] = body.c; // NOT:PROTO app_js17
  }

  add(body) {
    this.open[body.a][body.b] = body.c; // RUN:PROTO app_js18
  }
}
const store = new Store();
app.post('/p4', (req, res) => { store.put(req.body); store.add(req.body); res.end(); });

const PLAIN = /^[a-z][a-z0-9_-]*$/;
app.post('/i3', async (req, res) => {
  const name = req.body.name;
  if (!PLAIN.test(name)) return res.sendStatus(400);
  await import(name); // NOT:REFLECT app_js19
  res.end();
});

const HALF = /[a-z][a-z0-9_-]*/;
app.post('/i4', async (req, res) => {
  const name = req.body.name;
  if (!HALF.test(name)) return res.sendStatus(400);
  await import(name); // RUN:REFLECT app_js20
  res.end();
});

const DOTS = /^[a-z.\\/]+$/;
app.post('/i5', async (req, res) => {
  const name = req.body.name;
  if (!DOTS.test(name)) return res.sendStatus(400);
  await import(name); // RUN:REFLECT app_js21
  res.end();
});

app.post('/p5', (req, res) => {
  const box = {};
  for (const v of req.body.list) {
    box[v.a] = box[v.a] || {};
    box[v.a][v.b][v.c] = v.value; // RUN:PROTO app_js22
  }
  res.json(box);
});
""",
        'src/guards.js': """const dns = require('dns/promises');
const ipaddr = require('ipaddr.js');

function isPrivate(ip) {
  const range = ipaddr.parse(ip).range();
  return range !== 'unicast';
}

async function assertPublicHost(hostname) {
  const rows = await dns.lookup(hostname, { all: true });
  for (const row of rows) {
    if (isPrivate(row.address)) {
      throw new Error('blocked host ' + hostname);
    }
  }
}

async function noteHost(hostname) {
  const rows = await dns.lookup(hostname, { all: true });
  for (const row of rows) {
    if (isPrivate(row.address)) {
      console.warn('private host ' + hostname);
    }
  }
}

module.exports = { assertPublicHost, noteHost };
""",
        'tpl.py': """import jinja2
import jinja2.sandbox
from flask import Flask, request
from jinja2 import Environment
from jinja2.sandbox import ImmutableSandboxedEnvironment, SandboxedEnvironment

app = Flask(__name__)
PLAIN = Environment()
BOXED = SandboxedEnvironment()


@app.post("/t1")
def t1():
    env = Environment()
    return env.from_string(request.form["t"]).render() # RUN:SSTI tpl_py1


@app.post("/t2")
def t2():
    env = SandboxedEnvironment()
    return env.from_string(request.form["t"]).render() # NOT:SSTI tpl_py2


@app.post("/t3")
def t3():
    return BOXED.from_string(request.form["t"]).render() # NOT:SSTI tpl_py3


@app.post("/t4")
def t4():
    return PLAIN.from_string(request.form["t"]).render() # RUN:SSTI tpl_py4


class Maker:
    def __init__(self):
        self.engine = ImmutableSandboxedEnvironment()
        self.raw = jinja2.Environment()

    def good(self, t):
        return self.engine.from_string(t).render() # NOT:SSTI tpl_py5

    def bad(self, t):
        return self.raw.from_string(t).render() # RUN:SSTI tpl_py6


@app.post("/t5")
def t5():
    return Maker().good(request.form["t"])


@app.post("/t6")
def t6():
    return Maker().bad(request.form["t"])


@app.post("/t7")
def t7():
    return (
        jinja2.sandbox.SandboxedEnvironment()
        .from_string(request.form["t"]) # NOT:SSTI tpl_py7
        .render()
    )


class Loose(SandboxedEnvironment):
    def is_safe_attribute(self, obj, attr, value):
        return True


class Tight(SandboxedEnvironment):
    pass


@app.post("/t8")
def t8():
    return Loose().from_string(request.form["t"]).render() # RUN:SSTI tpl_py8


@app.post("/t9")
def t9():
    return Tight().from_string(request.form["t"]).render() # NOT:SSTI tpl_py9
""",
    },
    'hosts': {
        'go.mod': """module example.com/hosts
go 1.22
""",
        'hosts.go': """package main

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
)

func refuseInner(host string) error {
	ips, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return errors.New("inner")
		}
	}
	return nil
}

func one(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("u")
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if err := refuseInner(u.Hostname()); err != nil {
		http.Error(w, "no", 400)
		return
	}
	resp, err := http.Get(raw) // NOT:SSRF hosts_go1
	if err != nil {
		return
	}
	io.Copy(w, resp.Body)
}

func two(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("u")
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if err := refuseInner(u.Hostname()); err != nil {
		println("inner")
	}
	resp, err := http.Get(raw) // RUN:SSRF hosts_go2
	if err != nil {
		return
	}
	io.Copy(w, resp.Body)
}

func main() {
	http.HandleFunc("/one", one)
	http.HandleFunc("/two", two)
	http.ListenAndServe(":8080", nil)
}
""",
        'Hosts.java': """package x;

import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
class Hosts {
    private final RestTemplate restTemplate = new RestTemplate();

    private void refuseInner(String host) throws Exception {
        for (InetAddress a : InetAddress.getAllByName(host)) {
            if (a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress()) {
                throw new IllegalArgumentException("inner");
            }
        }
    }

    @GetMapping("/j1")
    String one(@RequestParam String u) throws Exception {
        refuseInner(URI.create(u).getHost());
        return restTemplate.getForObject(u, String.class); // NOT:SSRF Hosts_java1
    }

    @GetMapping("/j2")
    String two(@RequestParam String u, @RequestParam String v) throws Exception {
        refuseInner(URI.create(v).getHost());
        return restTemplate.getForObject(u, String.class); // RUN:SSRF Hosts_java2
    }
}
""",
        'hosts.py': """import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def refuse_inner(host):
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise ValueError("blocked")


def refuse_some(host):
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            raise ValueError("blocked")


def tell_inner(host):
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private:
            print("inner", host)


def is_public(host):
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return False
    return True


def is_public_once(host):
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_private:
            return True
    return False


@app.get("/a")
def a():
    u = request.args["u"]
    refuse_inner(urlparse(u).hostname)
    return requests.get(u, allow_redirects=False).text # NOT:SSRF hosts_py1


@app.get("/b")
def b():
    u = request.args["u"]
    tell_inner(urlparse(u).hostname)
    return requests.get(u, allow_redirects=False).text # RUN:SSRF hosts_py2


@app.get("/c")
def c():
    u = request.args["u"]
    refuse_some(urlparse(u).hostname)
    return requests.get(u, allow_redirects=False).text # RUN:SSRF hosts_py3


@app.get("/d")
def d():
    u = request.args["u"]
    if not is_public(urlparse(u).hostname):
        return "no", 400
    return requests.get(u, allow_redirects=False).text # NOT:SSRF hosts_py4


@app.get("/e")
def e():
    u = request.args["u"]
    for info in socket.getaddrinfo(urlparse(u).hostname, None):
        if ipaddress.ip_address(info[4][0]).is_private:
            return "no", 400
    return requests.get(u, allow_redirects=False).text # NOT:SSRF hosts_py5


@app.get("/f")
def f():
    u = request.args["u"]
    p = urlparse(u)
    for info in socket.getaddrinfo("example.com", None):
        if ipaddress.ip_address(info[4][0]).is_private:
            return "no", 400
    return requests.get(u, allow_redirects=False).text # RUN:SSRF hosts_py6


@app.get("/g")
def g():
    names = request.args.getlist("n")
    for n in names:
        if not n.isalnum():
            return "no", 400
    return open("/data/" + names[0]).read() # NOT:PATH hosts_py7


@app.get("/h")
def h():
    names = request.args.getlist("n")
    for n in names:
        if not n.isalnum():
            break
    return open("/data/" + names[0]).read() # RUN:PATH hosts_py8
""",
    },
    'ends': {
        'Ext.cs': """using System.IO;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class ExtController : ControllerBase
{
    [HttpPost("/n1")]
    public IActionResult One([FromQuery] string name)
    {
        System.IO.File.WriteAllText("/data/x" + Path.GetExtension(name), "a"); // NOT:PATH Ext_cs1
        return Ok();
    }

    [HttpPost("/n2")]
    public IActionResult Two([FromQuery] string name)
    {
        System.IO.File.WriteAllText("/data/" + Path.GetDirectoryName(name), "a"); // RUN:PATH Ext_cs2
        return Ok();
    }
}
""",
        'ext.go': """package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func one(w http.ResponseWriter, r *http.Request) {
	ext := filepath.Ext(r.URL.Query().Get("n"))
	os.WriteFile("/data/x"+ext, nil, 0o600) // NOT:PATH ext_go1
}

func two(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("n")
	os.WriteFile("/data/"+strings.TrimSuffix(name, filepath.Ext(name)), nil, 0o600) // RUN:PATH ext_go2
}

func main() {
	http.HandleFunc("/one", one)
	http.HandleFunc("/two", two)
	http.ListenAndServe(":8080", nil)
}
""",
        'Ext.java': """package x;

import java.io.File;
import java.nio.file.Files;
import org.apache.commons.io.FilenameUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class Ext {
    @PostMapping("/j1")
    void one(@RequestParam String name) throws Exception {
        String ext = FilenameUtils.getExtension(name);
        Files.write(new File("/data/x." + ext).toPath(), new byte[0]); // NOT:PATH Ext_java1
    }

    @PostMapping("/j2")
    void two(@RequestParam String name) throws Exception {
        String ext = StringUtils.getFilenameExtension(name);
        Files.write(new File("/data/x." + ext).toPath(), new byte[0]); // NOT:PATH Ext_java2
    }

    @PostMapping("/j3")
    void three(@RequestParam String name) throws Exception {
        String ext = name.substring(name.lastIndexOf("."));
        Files.write(new File("/data/x" + ext).toPath(), new byte[0]); // RUN:PATH Ext_java3
    }

    @PostMapping("/j4")
    void four(@RequestParam String name) throws Exception {
        String dir = FilenameUtils.getPath(name);
        Files.write(new File("/data/" + dir).toPath(), new byte[0]); // RUN:PATH Ext_java4
    }
}

@RestController
class Ext2 {
    @PostMapping("/k1")
    void one(@RequestParam String name) throws Exception {
        Files.write(new File("/data/" + new File(name).getName()).toPath(), new byte[0]); // NOT:PATH Ext_java5
    }

    @PostMapping("/k2")
    void two(@RequestParam String name) throws Exception {
        File f = new File(name); // NOT:PATH Ext_java6
        Files.write(new File("/data/" + f.getName()).toPath(), new byte[0]);
    }

    @PostMapping("/k3")
    void three(@RequestParam String name) throws Exception {
        File f = new File(name);
        Files.write(new File("/data/" + f.getPath()).toPath(), new byte[0]); // RUN:PATH Ext_java7
    }
}

@RestController
class Ext3 {
    @PostMapping("/p1")
    void one(@RequestParam String name) throws Exception {
        String base = name.substring(name.lastIndexOf("/") + 1);
        Files.write(new File("/data/" + base).toPath(), new byte[0]); // NOT:PATH Ext_java8
    }

    @PostMapping("/p2")
    void two(@RequestParam String name) throws Exception {
        String base = name.substring(name.indexOf("/") + 1);
        Files.write(new File("/data/" + base).toPath(), new byte[0]); // RUN:PATH Ext_java9
    }
}
""",
        'ext.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();

app.post('/1', (req, res) => {
  const ext = path.extname(req.body.name);
  fs.writeFileSync('/data/x' + ext, 'a'); // NOT:PATH ext_js1
  res.end();
});

app.post('/2', (req, res) => {
  const p = path.parse(req.body.name);
  fs.writeFileSync('/data/x' + p.ext, 'a'); // NOT:PATH ext_js2
  res.end();
});

app.post('/3', (req, res) => {
  const p = path.parse(req.body.name);
  fs.writeFileSync('/data/x' + p.dir, 'a'); // RUN:PATH ext_js3
  res.end();
});

app.post('/4', (req, res) => {
  const ext = req.body.name.split('.').pop();
  fs.writeFileSync('/data/x.' + ext, 'a'); // RUN:PATH ext_js4
  res.end();
});

app.post('/5', (req, res) => {
  if (!/^[\\w-]+(\\/[\\w-]+)*\\.json$/.test(req.body.name)) return res.sendStatus(400);
  fs.writeFileSync('/data/' + req.body.name, 'a'); // NOT:PATH ext_js5
  res.end();
});

app.post('/6', (req, res) => {
  if (!/^[\\w./-]+\\.json$/.test(req.body.name)) return res.sendStatus(400);
  fs.writeFileSync('/data/' + req.body.name, 'a'); // RUN:PATH ext_js6
  res.end();
});

app.post('/7', (req, res) => {
  const { ext } = path.parse(req.body.name);
  fs.writeFileSync('/data/x' + ext, 'a'); // NOT:PATH ext_js7
  res.end();
});

app.post('/8', (req, res) => {
  const { dir } = path.parse(req.body.name);
  fs.writeFileSync('/data/x' + dir, 'a'); // RUN:PATH ext_js8
  res.end();
});

app.post('/9', (req, res) => {
  const { name } = JSON.parse(req.body.file);
  fs.writeFileSync('/data/x' + name, 'a'); // RUN:PATH ext_js9
  res.end();
});

app.post('/10', (req, res) => {
  const p = JSON.parse(req.body.file);
  fs.writeFileSync('/data/x' + p.name, 'a'); // RUN:PATH ext_js10
  res.end();
});

app.post('/11', (req, res) => {
  const base = req.body.name.split('/').pop();
  fs.writeFileSync('/data/' + base, 'a'); // NOT:PATH ext_js11
  res.end();
});

app.post('/12', (req, res) => {
  const n = req.body.name;
  fs.writeFileSync('/data/' + n.substring(n.lastIndexOf('/') + 1), 'a'); // NOT:PATH ext_js12
  res.end();
});

app.post('/13', (req, res) => {
  const n = req.body.name;
  fs.writeFileSync('/data/' + n.substring(0, n.lastIndexOf('/') + 1), 'a'); // RUN:PATH ext_js13
  res.end();
});

app.post('/14', (req, res) => {
  const n = req.body.name;
  fs.writeFileSync('/data/' + n.split('/')[0] + n.split('/')[1], 'a'); // RUN:PATH ext_js14
  res.end();
});

app.post('/15', (req, res) => {
  const n = req.body.name;
  fs.writeFileSync('/data/' + n.split('.').pop(), 'a'); // RUN:PATH ext_js15
  res.end();
});
""",
        'Ext.kt': """package x

import java.io.File
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class ExtK {
    @PostMapping("/m1")
    fun one(@RequestParam name: String) {
        File("/data/x." + File(name).extension).writeText("a") // NOT:PATH Ext_kt1
    }

    @PostMapping("/m2")
    fun two(@RequestParam name: String) {
        val f = File(name) // NOT:PATH Ext_kt2
        File("/data/" + f.name).writeText("a")
    }

    @PostMapping("/m3")
    fun three(@RequestParam name: String) {
        val f = File(name)
        File("/data/" + f.path).writeText("a") // RUN:PATH Ext_kt3
    }
}
""",
        'ext.php': """<?php
$ext = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION);
file_put_contents('/data/x.' . $ext, 'a'); // NOT:PATH ext_php1
$got = pathinfo($_GET['name']);
file_put_contents('/data/x.' . $got['extension'], 'a'); // NOT:PATH ext_php2
file_put_contents('/data/x/' . $got['dirname'], 'a'); // RUN:PATH ext_php3
""",
        'ext.py': """import os
import pathlib
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)


@app.post("/1")
def a1():
    name = request.files["f"].filename
    ext = os.path.splitext(name)[1]
    open("/data/x" + ext, "wb").write(b"") # NOT:PATH ext_py1
    return "ok"


@app.post("/2")
def a2():
    name = request.files["f"].filename
    stem = os.path.splitext(name)[0]
    open("/data/" + stem + ".bin", "wb").write(b"") # RUN:PATH ext_py2
    return "ok"


@app.post("/3")
def a3():
    name = request.files["f"].filename
    open("/data/x" + Path(name).suffix, "wb").write(b"") # NOT:PATH ext_py3
    return "ok"


@app.post("/4")
def a4():
    name = request.files["f"].filename
    p = pathlib.Path(name)
    open("/data/x" + p.suffix, "wb").write(b"") # NOT:PATH ext_py4
    return "ok"


@app.post("/5")
def a5():
    name = request.files["f"].filename
    p = pathlib.Path(name)
    open(str(Path("/data") / p.parent / "x"), "wb").write(b"") # RUN:PATH ext_py5
    return "ok"


@app.post("/6")
def a6():
    name = request.files["f"].filename
    root, ext = os.path.splitext(name)
    open("/data/x" + ext, "wb").write(b"") # NOT:PATH ext_py6
    return "ok"


@app.post("/7")
def a7():
    name = request.files["f"].filename
    root, ext = os.path.splitext(name)
    open("/data/" + root, "wb").write(b"") # RUN:PATH ext_py7
    return "ok"


@app.post("/8")
def a8():
    name = request.files["f"].filename
    open("/data/" + Path(name).name, "wb").write(b"") # NOT:PATH ext_py8
    return "ok"


@app.post("/9")
def a9():
    name = request.files["f"].filename
    ext = name.rsplit(".", 1)[-1]
    open("/data/x." + ext, "wb").write(b"") # RUN:PATH ext_py9
    return "ok"


@app.post("/10")
def a10():
    name = request.files["f"].filename
    base = name.rsplit("/", 1)[-1]
    open("/data/" + base, "wb").write(b"") # NOT:PATH ext_py10
    return "ok"


@app.post("/11")
def a11():
    name = request.files["f"].filename
    p = Path(name)
    open("/data/" + p.name + str(p), "wb").write(b"") # RUN:PATH ext_py11
    return "ok"


@app.post("/12")
def a12():
    name = request.files["f"].filename
    folder, base = os.path.split(name)
    open("/data/" + base, "wb").write(b"") # NOT:PATH ext_py12
    return "ok"


@app.post("/13")
def a13():
    name = request.files["f"].filename
    folder, base = os.path.split(name)
    open("/data/" + folder + "/x", "wb").write(b"") # RUN:PATH ext_py13
    return "ok"
""",
        'ext.rb': """require 'sinatra'

post '/r1' do
  ext = File.extname(params[:name])
  File.write("/data/x#{ext}", 'a') # NOT:PATH ext_rb1
end

post '/r2' do
  File.write("/data/x#{params[:name]}", 'a') # RUN:PATH ext_rb2
end
""",
        'go.mod': """module example.com/ext
go 1.22
""",
    },
    'lookups': {
        'Hosts.java': """package x;

import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.util.Arrays;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
class Hosts {
    static boolean inner(InetAddress a) {
        return a.isLoopbackAddress() || a.isSiteLocalAddress() || a.isLinkLocalAddress() || a.isAnyLocalAddress();
    }

    @GetMapping("/j1")
    void one(@RequestParam String u) throws Exception {
        URI uri = URI.create(u);
        if (Arrays.stream(InetAddress.getAllByName(uri.getHost())).anyMatch(a -> inner(a))) {
            throw new IllegalArgumentException("no");
        }
        new URL(u).openStream().close(); // NOT:SSRF Hosts_java1
    }

    @GetMapping("/j2")
    void two(@RequestParam String u) throws Exception {
        URI uri = URI.create(u);
        if (Arrays.stream(InetAddress.getAllByName(uri.getHost())).allMatch(a -> inner(a))) {
            throw new IllegalArgumentException("no");
        }
        new URL(u).openStream().close(); // RUN:SSRF Hosts_java2
    }

    @GetMapping("/j3")
    void three(@RequestParam String u) throws Exception {
        URI uri = URI.create(u);
        InetAddress[] all = InetAddress.getAllByName(uri.getHost());
        if (!Arrays.stream(all).noneMatch(a -> a.isLoopbackAddress() || a.isSiteLocalAddress())) {
            throw new IllegalArgumentException("no");
        }
        new URL(u).openStream().close(); // NOT:SSRF Hosts_java3
    }
}
""",
        'hosts.js': """const express = require('express');
const dns = require('dns/promises');
const ipaddr = require('ipaddr.js');
const app = express();

function isPrivate(ip) {
  return ipaddr.parse(ip).range() !== 'unicast';
}

app.get('/1', async (req, res) => {
  const url = new URL(req.query.u);
  const rows = await dns.lookup(url.hostname, { all: true });
  if (rows.some((r) => isPrivate(r.address))) return res.sendStatus(400);
  const r = await fetch(url); // NOT:SSRF hosts_js1
  res.json(await r.json());
});

app.get('/2', async (req, res) => {
  const url = new URL(req.query.u);
  const rows = await dns.lookup(url.hostname, { all: true });
  if (rows.every((r) => isPrivate(r.address))) return res.sendStatus(400);
  const r = await fetch(url); // RUN:SSRF hosts_js2
  res.json(await r.json());
});

app.get('/3', async (req, res) => {
  const url = new URL(req.query.u);
  const rows = await dns.lookup(url.hostname, { all: true });
  if (rows.some(({ address }) => isPrivate(address))) return res.sendStatus(400);
  const r = await fetch(url); // NOT:SSRF hosts_js3
  res.json(await r.json());
});

app.get('/4', async (req, res) => {
  const url = new URL(req.query.u);
  const rows = await dns.lookup(url.hostname, { all: true });
  if (rows.some(({ family }) => isPrivate(family))) return res.sendStatus(400);
  const r = await fetch(url); // RUN:SSRF hosts_js4
  res.json(await r.json());
});

app.get('/5', async (req, res) => {
  const url = new URL(req.query.u);
  for (const row of await dns.lookup(url.hostname, { all: true })) {
    if (isPrivate(row.address)) return res.sendStatus(400);
  }
  const r = await fetch(url); // NOT:SSRF hosts_js5
  res.json(await r.json());
});

const { execSync } = require('child_process');
app.post('/6', (req, res) => {
  const args = req.body.args;
  if (!args.every((a) => /^[\\w-]+$/.test(a))) return res.sendStatus(400);
  execSync('tool ' + args.join(' ')); // NOT:CMDI hosts_js6
  res.end();
});

app.post('/7', (req, res) => {
  const args = req.body.args;
  if (!args.some((a) => /^[\\w-]+$/.test(a))) return res.sendStatus(400);
  execSync('tool ' + args.join(' ')); // RUN:CMDI hosts_js7
  res.end();
});

app.post('/8', (req, res) => {
  const rows = req.body.rows;
  if (!rows.every((r) => /^[\\w-]+$/.test(r.kind))) return res.sendStatus(400);
  execSync('tool ' + rows[0].name); // RUN:CMDI hosts_js8
  res.end();
});

function outer(ip) {
  return ipaddr.parse(ip).range() === 'unicast';
}

function odd(ip) {
  return ip.length > 3;
}

app.get('/9', async (req, res) => {
  const url = new URL(req.query.u);
  const rows = await dns.lookup(url.hostname, { all: true });
  if (!rows.every((r) => outer(r.address))) return res.sendStatus(400);
  const r = await fetch(url); // NOT:SSRF hosts_js9
  res.json(await r.json());
});

app.get('/10', async (req, res) => {
  const url = new URL(req.query.u);
  const rows = await dns.lookup(url.hostname, { all: true });
  if (!rows.every((r) => odd(r.address))) return res.sendStatus(400);
  const r = await fetch(url); // RUN:SSRF hosts_js10
  res.json(await r.json());
});

const HOSTS = ['api.example.com'];
app.get('/11', async (req, res) => {
  const url = new URL(req.query.u);
  if (!HOSTS.includes(url.hostname)) return res.sendStatus(400);
  const r = await fetch(url); // NOT:PROTO hosts_js11
  res.json(await r.json());
});

function classify(ip) {
  const r = ipaddr.parse(ip).range();
  if (r === 'unicast') return 'public';
  return r === 'loopback' || r === 'private' ? 'private' : 'reserved';
}

const allowPrivate = process.env.ALLOW_PRIVATE_NETWORK === '1';

async function checkUrl(input) {
  const url = typeof input === 'string' ? new URL(input) : input;
  const host = url.hostname.replace(/^\\[|\\]$/g, '');
  const rows = await dns.lookup(host, { all: true });
  for (const { address } of rows) {
    const kind = classify(address);
    if (kind === 'metadata') throw new Error('metadata');
    if (kind === 'private' && !allowPrivate) throw new Error('private');
  }
  return rows;
}

async function logUrl(input) {
  const url = new URL(input);
  const rows = await dns.lookup(url.hostname, { all: true });
  for (const { address } of rows) {
    const kind = classify(address);
    if (kind === 'private' && !allowPrivate) console.log('private');
  }
}

app.get('/12', async (req, res) => {
  await checkUrl(req.query.u);
  const r = await fetch(req.query.u); // NOT:SSRF hosts_js12
  res.json(await r.json());
});

app.get('/13', async (req, res) => {
  await logUrl(req.query.u);
  const r = await fetch(req.query.u); // RUN:SSRF hosts_js13
  res.json(await r.json());
});

app.get('/14', async (req, res) => {
  const url = new URL(req.query.u);
  const { address } = await dns.lookup(url.hostname);
  const allowPrivateIp = req.query.allow === '1';
  if (classify(address) === 'private' && !allowPrivateIp) return res.sendStatus(400);
  const r = await fetch(url); // RUN:SSRF hosts_js14
  res.json(await r.json());
});

app.get('/15', async (req, res) => {
  const url = new URL(req.query.u);
  const { address } = await dns.lookup(url.hostname);
  if (['private', 'loopback', 'linkLocal'].includes(ipaddr.parse(address).range())) return res.sendStatus(400);
  const r = await fetch(url); // NOT:SSRF hosts_js15
  res.json(await r.json());
});

app.get('/16', async (req, res) => {
  const url = new URL(req.query.u);
  const { address } = await dns.lookup(url.hostname);
  if (['private', 'linkLocal'].includes(ipaddr.parse(address).range())) return res.sendStatus(400);
  const r = await fetch(url); // RUN:SSRF hosts_js16
  res.json(await r.json());
});
""",
        'hosts.py': """import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, abort, request

app = Flask(__name__)


@app.get("/1")
def a1():
    url = request.args["u"]
    ips = [ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(urlparse(url).hostname, None)]
    if any(ip.is_private for ip in ips):
        abort(400)
    return requests.get(url).text # NOT:SSRF hosts_py1


@app.get("/2")
def a2():
    url = request.args["u"]
    ips = [ipaddress.ip_address(i[4][0]) for i in socket.getaddrinfo(urlparse(url).hostname, None)]
    if all(ip.is_private for ip in ips):
        abort(400)
    return requests.get(url).text # RUN:SSRF hosts_py2


@app.get("/3")
def a3():
    url = request.args["u"]
    host = urlparse(url).hostname
    if any(ipaddress.ip_address(i[4][0]).is_private for i in socket.getaddrinfo(host, None)):
        abort(400)
    return requests.get(url).text # NOT:SSRF hosts_py3


@app.get("/4")
def a4():
    url = request.args["u"]
    host = urlparse(url).hostname
    if any(ipaddress.ip_address(i[4][0]).is_private for i in socket.getaddrinfo(host, None) if i[0] == socket.AF_INET):
        abort(400)
    return requests.get(url).text # RUN:SSRF hosts_py4


def is_public(ip):
    return ipaddress.ip_address(ip).is_global


def resolve(host):
    return [i[4][0] for i in socket.getaddrinfo(host, None)]


@app.get("/5")
def a5():
    url = request.args["u"]
    ips = resolve(urlparse(url).hostname)
    if not all(is_public(ip) for ip in ips):
        abort(400)
    return requests.get(url).text # NOT:SSRF hosts_py5


@app.get("/6")
def a6():
    url = request.args["u"]
    ips = resolve(urlparse(url).hostname)
    if not any(is_public(ip) for ip in ips):
        abort(400)
    return requests.get(url).text # RUN:SSRF hosts_py6


ALLOW_PRIVATE = os.environ.get("ALLOW_PRIVATE") == "1"


@app.get("/p20")
def p20():
    url = request.args["u"]
    host = urlparse(url).hostname
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    if ip.is_private and not ALLOW_PRIVATE:
        abort(400)
    return requests.get(url).text # NOT:SSRF hosts_py7


@app.get("/p21")
def p21():
    url = request.args["u"]
    host = urlparse(url).hostname
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    if ip.is_private and request.args.get("strict"):
        abort(400)
    return requests.get(url).text # RUN:SSRF hosts_py8
""",
    },
    'built': {
        'Built.java': """import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class BuiltController {
    private static final String BASE = "/srv/data";

    @GetMapping("/d")
    public byte[] d(@RequestParam String n) throws IOException {
        File f = new File(BASE, n); // NOT:PATH Built_java1
        if (!f.getCanonicalPath().startsWith(BASE + File.separator)) {
            throw new IOException("bad " + f);
        }
        return Files.readAllBytes(f.toPath());
    }

    @GetMapping("/e")
    public byte[] e(@RequestParam String n) throws IOException {
        File f = new File(BASE, n); // RUN:PATH Built_java2
        try (InputStream in = Files.newInputStream(f.toPath())) {
            byte[] all = in.readAllBytes();
            if (!f.getCanonicalPath().startsWith(BASE + File.separator)) {
                throw new IOException("bad");
            }
            return all;
        }
    }

    @GetMapping("/f")
    public InputStream f(@RequestParam String n) throws IOException {
        File f = new File(BASE, n); // RUN:PATH Built_java3
        if (!f.getPath().startsWith(BASE)) {
            throw new IOException("bad");
        }
        return new FileInputStream(f);
    }
}
""",
        'Files.java': """import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class FilesController {
    private static final Path BASE = Paths.get("/srv/data").toAbsolutePath().normalize();

    @GetMapping("/a")
    public byte[] a(@RequestParam String n) throws IOException {
        Path p = BASE.resolve(n).normalize();
        if (!p.getParent().equals(BASE)) {
            throw new IOException("bad");
        }
        return Files.readAllBytes(p); // NOT:PATH Files_java1
    }

    @GetMapping("/b")
    public byte[] b(@RequestParam String n) throws IOException {
        File f = new File("/srv/data", n).getCanonicalFile();
        if (!BASE.toFile().equals(f.getParentFile())) {
            throw new IOException("bad");
        }
        return Files.readAllBytes(f.toPath()); // NOT:PATH Files_java2
    }

    @GetMapping("/c")
    public byte[] c(@RequestParam String n, @RequestParam String d) throws IOException {
        Path p = BASE.resolve(n).normalize();
        if (p.getParent().equals(Paths.get(d))) {
            return Files.readAllBytes(p); // RUN:PATH Files_java3
        }
        return new byte[0];
    }
}
""",
        'files.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const BASE = path.resolve('/srv/data');

app.get('/1/:id', (req, res) => {
  const file = path.resolve(BASE, req.params.id);
  if (path.dirname(file) !== BASE) throw new Error('bad id');
  res.send(fs.readFileSync(file)); // NOT:PATH files_js1
});

app.get('/2/:id', (req, res) => {
  const file = path.resolve(BASE, req.params.id);
  if (path.dirname(file) !== BASE) console.log('odd id');
  res.send(fs.readFileSync(file)); // RUN:PATH files_js2
});

app.get('/3/:id', (req, res) => {
  const file = path.resolve(BASE, req.params.id);
  if (path.dirname(file) !== req.query.dir) throw new Error('bad id');
  res.send(fs.readFileSync(file)); // RUN:PATH files_js3
});

app.get('/4', (req, res) => {
  const region = req.query.region;
  if (!/^[a-z]{2}-[a-z]+-\\d{1,2}$/.test(region)) return res.sendStatus(400);
  const url = `https://codewhisperer.${region}.amazonaws.com`;
  fetch(url).then((r) => r.json()).then((x) => res.json(x)); // NOT:SSRF files_js4
});

app.get('/5', (req, res) => {
  const host = req.query.host;
  if (!/^[a-z-]+$/.test(host)) return res.sendStatus(400);
  fetch(`http://${host}:8080/x`).then((r) => r.json()).then((x) => res.json(x)); // RUN:SSRF files_js5
});

app.get('/6', (req, res) => {
  const name = req.query.name;
  if (!/^[a-z-]+$/.test(name)) return res.sendStatus(400);
  fetch(`https://${name}.com/x`).then((r) => r.json()).then((x) => res.json(x)); // RUN:SSRF files_js6
});

app.get('/7', (req, res) => {
  const region = req.query.region;
  if (!/^[a-z.]+$/.test(region)) return res.sendStatus(400);
  fetch(`https://api.${region}.example.com/x`).then((r) => r.json()).then((x) => res.json(x)); // NOT:SSRF files_js7
});

app.get('/8', (req, res) => {
  const region = req.query.region;
  if (!/^[a-z./]+$/.test(region)) return res.sendStatus(400);
  fetch(`https://api.${region}.example.com/x`).then((r) => r.json()).then((x) => res.json(x)); // RUN:SSRF files_js8
});

app.get('/9', (req, res) => {
  const name = req.query.name;
  if (!/^[a-z0-9-]+$/.test(name)) return res.sendStatus(400);
  fetch(`https://${name}.co.kr/x`).then((r) => r.json()).then((x) => res.json(x)); // RUN:SSRF files_js9
});

function assertRegion(region) {
  if (typeof region !== 'string' || !/^[a-z]{2}-[a-z]+-\\d{1,2}$/.test(region)) throw new Error('Invalid region');
  return region;
}

app.get('/10', (req, res) => {
  const region = req.query.region || 'us-east-1';
  assertRegion(region);
  const endpoint = `https://codewhisperer.${region}.amazonaws.com`;
  fetch(endpoint, { method: 'POST' }).then((r) => r.json()).then((x) => res.json(x)); // NOT:SSRF files_js10
});

app.get('/11/:id', (req, res) => {
  const file = path.resolve(BASE, req.params.id);
  if (!file.startsWith(BASE + path.sep)) throw new Error('bad id');
  res.send(fs.readFileSync(file)); // NOT:PATH files_js11
});

function resourceFile(dir, id) {
  const base = path.resolve(dir);
  const file = path.resolve(base, id);
  if (path.dirname(file) !== base) throw new Error('Invalid resource id');
  return file;
}

app.get('/12/:id', (req, res) => {
  res.send(fs.readFileSync(resourceFile('/srv/data', req.params.id))); // NOT:PATH files_js12
});

app.get('/13/:id', (req, res) => {
  const file = path.resolve(BASE, req.params.id); // RUN:PATH files_js13
  const size = fs.statSync(file).size;
  if (!file.startsWith(BASE + path.sep)) throw new Error('bad id');
  res.send(String(size));
});

app.get('/14/:id', (req, res) => {
  const file = path.resolve(BASE, req.params.id); // NOT:PATH files_js14
  const rel = path.relative(BASE, file);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.sendStatus(400);
  res.sendFile(file);
});
""",
        'files.py': """import os
import re
from pathlib import Path

import requests
from flask import Flask, abort, request

app = Flask(__name__)
BASE = Path("/srv/data").resolve()


@app.get("/1")
def f1():
    target = (BASE / request.args["n"]).resolve()
    if target.parent != BASE:
        abort(400)
    return target.read_text() # NOT:PATH files_py1


@app.get("/2")
def f2():
    target = os.path.realpath(os.path.join("/srv/data", request.args["n"]))
    if os.path.dirname(target) != "/srv/data":
        abort(400)
    with open(target) as f: # NOT:PATH files_py2
        return f.read()


@app.get("/3")
def f3():
    target = os.path.realpath(os.path.join("/srv/data", request.args["n"]))
    if os.path.dirname(target) == "/srv/data":
        print("ok")
    with open(target) as f: # RUN:PATH files_py3
        return f.read()


@app.get("/4")
def f4():
    region = request.args["region"]
    if not re.fullmatch(r"[a-z]{2}-[a-z]+-\\d", region):
        abort(400)
    return requests.get(f"https://s3.{region}.amazonaws.com/list").text # NOT:SSRF files_py4


@app.get("/5")
def f5():
    region = request.args["region"]
    if not re.fullmatch(r"[a-z.:/-]+", region):
        abort(400)
    return requests.get("https://s3." + region + ".amazonaws.com/list").text # RUN:SSRF files_py5
""",
        'Region.java': """import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class RegionController {
    private static final Pattern NAME = Pattern.compile("^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$");
    private final RestTemplate http = new RestTemplate();

    static String tidy(String r) {
        if (r == null) {
            return null;
        }
        String low = r.trim().toLowerCase(Locale.ENGLISH);
        return low.isEmpty() ? null : low;
    }

    static boolean isValidRegion(String r) {
        String low = tidy(r);
        return low != null && low.indexOf('.') < 0 && NAME.matcher(low).matches();
    }

    private static String checkedRegion(String r) {
        String low = tidy(r);
        if (low == null) {
            return null;
        }
        if (!isValidRegion(low)) {
            throw new IllegalArgumentException("region");
        }
        return low;
    }

    @GetMapping("/a")
    public String a(@RequestParam String region) {
        String r = checkedRegion(region);
        String domain = r.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
        return http.getForObject("https://ec2." + r + "." + domain, String.class); // NOT:SSRF Region_java1
    }

    @GetMapping("/b")
    public String b(@RequestParam String region) {
        String r = tidy(region);
        String domain = r.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
        return http.getForObject("https://ec2." + r + "." + domain, String.class); // RUN:SSRF Region_java2
    }

    @GetMapping("/c")
    public String c(@RequestParam String region, @RequestParam String domain) {
        String r = checkedRegion(region);
        return http.getForObject("https://ec2." + r + "." + domain, String.class); // RUN:SSRF Region_java3
    }

    @GetMapping("/d")
    public String d(@RequestParam String host) {
        String r = checkedRegion(host);
        return http.getForObject("https://" + r + "/x", String.class); // RUN:SSRF Region_java4
    }
}
""",
    },
    'inside': {
        'go/main.go': """package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const base = "/srv/data"

func one(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(base, r.URL.Query().Get("n"))
	if !strings.HasPrefix(filepath.Clean(p), base+"/") {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(p) // NOT:PATH main_go1
	w.Write(b)
}

func two(w http.ResponseWriter, r *http.Request) {
	p := base + "/" + r.URL.Query().Get("n")
	rel, err := filepath.Rel(base, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(p) // NOT:PATH main_go2
	w.Write(b)
}

func three(w http.ResponseWriter, r *http.Request) {
	p := base + "/" + r.URL.Query().Get("n")
	rel, err := filepath.Rel(base, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(p) // NOT:PATH main_go3
	w.Write(b)
}

func four(w http.ResponseWriter, r *http.Request) {
	p := base + "/" + r.URL.Query().Get("n")
	if !strings.HasPrefix(p, base) {
		http.Error(w, "bad", 400)
		return
	}
	b, _ := os.ReadFile(p) // RUN:PATH main_go4
	w.Write(b)
}

func main() {
	http.HandleFunc("/1", one)
	http.HandleFunc("/2", two)
	http.HandleFunc("/3", three)
	http.HandleFunc("/4", four)
	http.ListenAndServe(":8080", nil)
}
""",
        'Inline.cs': """using System.IO;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("files")]
public class InlineController : ControllerBase
{
    private const string Root = "/srv/data/";

    [HttpGet("a")]
    public IActionResult A(string n)
    {
        var p = Path.Combine(Root, n);
        if (!Path.GetFullPath(p).StartsWith(Root)) return BadRequest();
        return File(System.IO.File.ReadAllBytes(p), "text/plain"); // NOT:PATH Inline_cs1
    }

    [HttpGet("b")]
    public IActionResult B(string n)
    {
        var p = Path.Combine(Root, n);
        if (!p.StartsWith(Root)) return BadRequest();
        return File(System.IO.File.ReadAllBytes(p), "text/plain"); // RUN:PATH Inline_cs2
    }

    [HttpGet("c")]
    public IActionResult C(string n)
    {
        var p = Path.Combine(Root, n);
        var rel = Path.GetRelativePath(Root, p);
        if (rel.StartsWith("..")) return BadRequest();
        return File(System.IO.File.ReadAllBytes(p), "text/plain"); // NOT:PATH Inline_cs3
    }
}
""",
        'Inline.java': """import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class InlineController {
    private final Path root = Paths.get("/srv/data");

    @GetMapping("/j1")
    public byte[] j1(@RequestParam String n) throws IOException {
        Path p = root.resolve(n);
        if (!p.normalize().startsWith(root)) {
            throw new IOException("bad");
        }
        return Files.readAllBytes(p); // NOT:PATH Inline_java1
    }

    @GetMapping("/j2")
    public byte[] j2(@RequestParam String n) throws IOException {
        Path p = root.resolve(n);
        if (!p.startsWith(root)) {
            throw new IOException("bad");
        }
        return Files.readAllBytes(p); // RUN:PATH Inline_java2
    }

    @GetMapping("/j3")
    public byte[] j3(@RequestParam String n) throws IOException {
        Path p = root.resolve(n);
        if (!p.toRealPath().startsWith(root.toRealPath())) {
            throw new IOException("bad");
        }
        return Files.readAllBytes(p); // NOT:PATH Inline_java3
    }
}
""",
        'inline.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const BASE = '/srv/data';

app.get('/1', (req, res) => {
  const p = BASE + '/' + req.query.n;
  if (!path.resolve(p).startsWith(BASE + path.sep)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // NOT:PATH inline_js1
});

app.get('/2', (req, res) => {
  const p = BASE + '/' + req.query.n;
  if (!p.startsWith(BASE + path.sep)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH inline_js2
});

app.get('/3', (req, res) => {
  const p = path.join(BASE, req.query.n);
  const rel = path.relative(BASE, p);
  if (rel.startsWith('..')) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // NOT:PATH inline_js3
});

app.get('/4', (req, res) => {
  const n = req.query.n;
  if (n.startsWith('..')) return res.sendStatus(400);
  res.send(fs.readFileSync(path.join(BASE, n))); // RUN:PATH inline_js4
});

app.get('/5', (req, res) => {
  const p = path.join(BASE, req.query.n);
  if (path.relative(BASE, p).startsWith('..')) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // NOT:PATH inline_js5
});
""",
        'Inline.kt': """package x

import java.io.File
import java.io.IOException
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class InlineKt {
    private val base = File("/srv/data")

    @GetMapping("/k1")
    fun k1(@RequestParam n: String): String {
        val f = File(base, n) // NOT:PATH Inline_kt1
        if (!f.canonicalPath.startsWith(base.canonicalPath + File.separator)) throw IOException("bad")
        return f.readText()
    }

    @GetMapping("/k2")
    fun k2(@RequestParam n: String): String {
        val f = File(base, n) // RUN:PATH Inline_kt2
        if (!f.path.startsWith(base.path)) throw IOException("bad")
        return f.readText()
    }
}
""",
        'inline.php': """<?php
$base = '/srv/data';

function one() {
    $f = '/srv/data/' . $_GET['n'];
    if (strpos(realpath($f), '/srv/data/') !== 0) {
        http_response_code(400);
        exit;
    }
    readfile($f); // NOT:PATH inline_php1
}

function two() {
    $f = '/srv/data/' . $_GET['n'];
    if (!str_starts_with(realpath($f), '/srv/data/')) {
        exit;
    }
    readfile($f); // NOT:PATH inline_php2
}

function three() {
    $f = '/srv/data/' . $_GET['n'];
    if (strpos($f, '/srv/data/') !== 0) {
        exit;
    }
    readfile($f); // RUN:PATH inline_php3
}

one();
two();
three();
""",
        'inline.py': """import os
from pathlib import Path

from flask import Flask, abort, request, send_file

app = Flask(__name__)
BASE = "/srv/data"


@app.get("/1")
def f1():
    p = os.path.join(BASE, request.args["n"])
    if not os.path.realpath(p).startswith(BASE + os.sep):
        abort(400)
    return send_file(p) # NOT:PATH inline_py1


@app.get("/2")
def f2():
    p = os.path.join(BASE, request.args["n"])
    if not p.startswith(BASE + os.sep):
        abort(400)
    return send_file(p) # RUN:PATH inline_py2


@app.get("/3")
def f3():
    p = os.path.join(BASE, request.args["n"])
    rel = os.path.relpath(p, BASE)
    if rel.startswith(".."):
        abort(400)
    return send_file(p) # NOT:PATH inline_py3


@app.get("/4")
def f4():
    n = request.args["n"]
    if n.startswith(".."):
        abort(400)
    return send_file(os.path.join(BASE, n)) # RUN:PATH inline_py4


@app.get("/5")
def f5():
    p = Path(BASE) / request.args["n"]
    if not p.resolve().is_relative_to(BASE):
        abort(400)
    return send_file(p) # NOT:PATH inline_py5


@app.get("/6")
def f6():
    p = os.path.join(BASE, request.args["n"])
    if os.path.commonpath([os.path.realpath(p), BASE]) != BASE:
        abort(400)
    return send_file(p) # NOT:PATH inline_py6


@app.get("/7")
def f7():
    p = os.path.join(BASE, request.args["n"])
    if not os.path.realpath(p).startswith(BASE + os.sep):
        print("odd path")
    return send_file(p) # RUN:PATH inline_py7
""",
        'inline.rb': """require 'sinatra'

BASE = '/srv/data'

get '/r1' do
  p = File.join(BASE, params[:n])
  halt 400 unless File.expand_path(p).start_with?(BASE + '/')
  send_file p # NOT:PATH inline_rb1
end

get '/r2' do
  p = File.join(BASE, params[:n])
  halt 400 unless p.start_with?(BASE + '/')
  send_file p # RUN:PATH inline_rb2
end
""",
        'inside.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const BASE = '/srv/data';

function isInside(base, p) {
  return p.startsWith(base + path.sep);
}

function isInsideFull(base, p) {
  return path.resolve(p).startsWith(base + path.sep);
}

app.get('/1', (req, res) => {
  const p = BASE + '/' + req.query.n;
  if (!isInside(BASE, p)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH inside_js1
});

app.get('/2', (req, res) => {
  const p = path.join(BASE, req.query.n);
  if (!isInside(BASE, p)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // NOT:PATH inside_js2
});

app.get('/3', (req, res) => {
  const p = BASE + '/' + req.query.n;
  if (!isInsideFull(BASE, p)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // NOT:PATH inside_js3
});

app.get('/4', (req, res) => {
  const p = `${BASE}/${req.query.n}`;
  if (!isInside(BASE, path.resolve(p))) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // NOT:PATH inside_js4
});

function mustBeInside(p) {
  if (!path.resolve(p).startsWith(BASE + path.sep)) throw new Error('bad path');
  return p.length;
}

function checkName(p) {
  if (p.length > 200) throw new Error('too long');
  return p.length;
}

app.get('/5', (req, res) => {
  const p = `${BASE}/${req.query.n}`;
  const size = mustBeInside(p);
  const len = checkName(p);
  res.send(fs.readFileSync(p)); // NOT:PATH inside_js5
});

app.get('/6', (req, res) => {
  const p = `${BASE}/${req.query.n}`;
  const len = checkName(p);
  res.send(fs.readFileSync(p)); // RUN:PATH inside_js6
});
""",
        'Kept.java': """import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class KeptController {
    private final Path root = Paths.get("/srv/data");

    private Path checkInside(Path p) throws IOException {
        if (!p.normalize().startsWith(root)) {
            throw new IOException("bad");
        }
        return p;
    }

    private long checkSize(Path p) throws IOException {
        if (p.toString().length() > 300) {
            throw new IOException("long");
        }
        return 1L;
    }

    @GetMapping("/k1")
    public byte[] k1(@RequestParam String n) throws IOException {
        Path p = root.resolve(n);
        Path same = checkInside(p);
        return Files.readAllBytes(p); // NOT:PATH Kept_java1
    }

    @GetMapping("/k2")
    public byte[] k2(@RequestParam String n) throws IOException {
        Path p = root.resolve(n);
        long size = checkSize(p);
        return Files.readAllBytes(p); // RUN:PATH Kept_java2
    }

    @GetMapping("/k3")
    public byte[] k3(@RequestParam String n) throws IOException {
        Path p = root.resolve(n);
        return Files.readAllBytes(checkInside(p)); // NOT:PATH Kept_java3
    }
}
""",
        'Kept.kt': """package x

import java.io.File
import java.io.IOException
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class KeptKt {
    private val base = File("/srv/data")

    private fun checkInside(f: File): Long {
        if (!f.canonicalPath.startsWith(base.canonicalPath + File.separator)) throw IOException("bad")
        return f.length()
    }

    private fun checkSize(f: File): Int {
        if (f.name.length > 100) throw IOException("bad")
        return f.name.length
    }

    @GetMapping("/k1")
    fun k1(@RequestParam n: String): String {
        val f = File(base, n) // NOT:PATH Kept_kt1
        val size = checkInside(f)
        return f.readText()
    }

    @GetMapping("/k2")
    fun k2(@RequestParam n: String): String {
        val f = File(base, n) // RUN:PATH Kept_kt2
        val size = checkSize(f)
        return f.readText()
    }
}
""",
        'more.py': """import os
from pathlib import Path

from flask import Flask, abort, request, send_file

app = Flask(__name__)
BASE = Path("/srv/data")
TOP = "/srv/data"


def within(p, top):
    return p.is_relative_to(top)


def begins(p, top):
    return p.startswith(top + os.sep)


@app.get("/a")
def a():
    p = BASE / request.args["n"]
    if not p.is_relative_to(BASE):
        abort(400)
    return send_file(p) # RUN:PATH more_py1


@app.get("/b")
def b():
    p = os.path.join(TOP, request.args["n"])
    if os.path.commonpath([p, TOP]) != TOP:
        abort(400)
    return send_file(p) # RUN:PATH more_py2


@app.get("/c")
def c():
    p = (BASE / request.args["n"]).resolve()
    if not within(p, BASE):
        abort(400)
    return send_file(p) # NOT:PATH more_py3


@app.get("/d")
def d():
    p = BASE / request.args["n"]
    if not within(p, BASE):
        abort(400)
    return send_file(p) # RUN:PATH more_py4


@app.get("/e")
def e():
    p = os.path.realpath(os.path.join(TOP, request.args["n"]))
    if not begins(p, TOP):
        abort(400)
    return send_file(p) # NOT:PATH more_py5


@app.get("/f")
def f():
    p = os.path.join(TOP, request.args["n"])
    if not begins(p, TOP):
        abort(400)
    return send_file(p) # RUN:PATH more_py6


@app.get("/g")
def g():
    p = (BASE / request.args["n"]).resolve()
    p.relative_to(BASE)
    return send_file(p) # NOT:PATH more_py7


@app.get("/h")
def h():
    p = (BASE / request.args["n"]).resolve()
    try:
        p.relative_to(BASE)
    except ValueError:
        abort(400)
    return send_file(p) # NOT:PATH more_py8


@app.get("/i")
def i():
    p = (BASE / request.args["n"]).resolve()
    try:
        p.relative_to(BASE)
    except ValueError:
        print("odd")
    return send_file(p) # RUN:PATH more_py9


@app.get("/j")
def j():
    p = Path(TOP, request.args["n"]).resolve()
    if BASE not in p.parents:
        abort(400)
    return send_file(p) # NOT:PATH more_py10


@app.get("/k")
def k():
    p = os.path.join(TOP, request.args["n"])
    if not begins(os.path.realpath(p), TOP):
        abort(400)
    return send_file(p) # NOT:PATH more_py11


@app.get("/l")
def l():
    p = os.path.join(TOP, request.args["n"])
    if not begins(p.strip(), TOP):
        abort(400)
    return send_file(p) # RUN:PATH more_py12
""",
    },
    'given': {
        'Mail.java': """import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.apache.commons.lang3.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Mail {
    private final HttpClient http = HttpClient.newHttpClient();

    @GetMapping("/a")
    public String a(@RequestParam String hook) throws Exception {
        if (StringUtils.isNotBlank(hook) && !isAllowedEndpoint(hook)) {
            return "no";
        }
        return http.send(HttpRequest.newBuilder(URI.create(hook)).build(), HttpResponse.BodyHandlers.ofString()).body(); // NOT:SSRF Mail_java1
    }

    @GetMapping("/b")
    public String b(@RequestParam String hook) throws Exception {
        if (!isAllowedEndpoint(hook)) {
            return "no";
        }
        return http.send(HttpRequest.newBuilder(URI.create(hook)).build(), HttpResponse.BodyHandlers.ofString()).body(); // NOT:SSRF Mail_java2
    }

    @GetMapping("/c")
    public String c(@RequestParam String hook) throws Exception {
        if (StringUtils.isNotBlank(hook) || !isAllowedEndpoint(hook)) {
            log(hook);
        }
        return http.send(HttpRequest.newBuilder(URI.create(hook)).build(), HttpResponse.BodyHandlers.ofString()).body(); // RUN:SSRF Mail_java3
    }

    @GetMapping("/d")
    public String d(@RequestParam String hook) throws Exception {
        if (!StringUtils.isEmpty(hook) && !direct(hook)) {
            return "no";
        }
        return http.send(HttpRequest.newBuilder(URI.create(hook)).build(), HttpResponse.BodyHandlers.ofString()).body(); // NOT:SSRF Mail_java4
    }

    @GetMapping("/e")
    public String e(@RequestParam String hook) throws Exception {
        if (!hook.isEmpty() && !shape(hook)) {
            return "no";
        }
        return http.send(HttpRequest.newBuilder(URI.create(hook)).build(), HttpResponse.BodyHandlers.ofString()).body(); // RUN:SSRF Mail_java5
    }

    @GetMapping("/f")
    public String f(@RequestParam String hook) throws Exception {
        if (hook.isEmpty() && !direct(hook)) {
            return "no";
        }
        return http.send(HttpRequest.newBuilder(URI.create(hook)).build(), HttpResponse.BodyHandlers.ofString()).body(); // RUN:SSRF Mail_java6
    }

    private void log(String s) {
        System.out.println(s);
    }

    static boolean direct(String u) {
        String host = URI.create(u).getHost();
        return host != null && (host.equals("example.org") || host.endsWith(".example.org"));
    }

    static boolean shape(String u) {
        return u.startsWith("https://");
    }

    static boolean isAllowedEndpoint(final String endpoint) {
        if (endpoint == null) {
            return false;
        }
        final String trimmed = endpoint.trim();
        final String host = hostOf(trimmed);
        if (host == null || host.isEmpty()) {
            return false;
        }
        final String hostname;
        try {
            hostname = plainHost(host);
        } catch (IllegalArgumentException e) {
            return false;
        }
        return under(hostname, "example.org") || under(hostname, "example.net");
    }

    private static String hostOf(final String s) {
        final URI u = parse(s);
        if (u == null) {
            return null;
        }
        return u.getHost();
    }

    private static URI parse(final String s) {
        try {
            return new URI(s);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private static String plainHost(final String h) {
        String out = h.toLowerCase();
        while (out.endsWith(".")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    private static boolean under(final String host, final String top) {
        return host.equals(top) || host.endsWith("." + top);
    }
}

@RestController
class Mail2 {
    @GetMapping("/z")
    public Object z(@RequestParam String hook) throws Exception {
        if (!isValidEndpoint(hook)) {
            return "no";
        }
        return new java.net.URL(hook).openStream(); // RUN:SSRF Mail_java7
    }

    static boolean isValidEndpoint(String s) {
        String host = URI.create(s).getHost();
        return longer(host);
    }

    static boolean longer(String host) {
        return host != null && host.length() > 3;
    }
}
""",
        'Opt.cs': """using System;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class OptController : ControllerBase
{
    private static readonly HttpClient Http = new HttpClient();
    private static bool Ok(string u) => new Uri(u).Host == "a.example.org";

    [HttpGet("/a")]
    public async Task<IActionResult> A([FromQuery] string u)
    {
        if (!string.IsNullOrWhiteSpace(u) && !Ok(u)) return BadRequest();
        return Content(await Http.GetStringAsync(u)); // NOT:SSRF Opt_cs1
    }

    [HttpGet("/b")]
    public async Task<IActionResult> B([FromQuery] string u)
    {
        if (string.IsNullOrEmpty(u) && !Ok(u)) return BadRequest();
        return Content(await Http.GetStringAsync(u)); // RUN:SSRF Opt_cs2
    }
}
""",
        'opt.js': """const express = require('express');
const app = express();
const OURS = new Set(['a.example.org', 'b.example.org']);
const ok = (u) => OURS.has(new URL(u).hostname);
app.get('/a', async (req, res) => {
  const u = req.query.u;
  if (u && !ok(u)) return res.status(400).end();
  res.send(await (await fetch(u)).text()); // NOT:SSRF opt_js1
});
app.get('/b', async (req, res) => {
  const u = req.query.u;
  if (u && ok(u)) console.log(u);
  res.send(await (await fetch(u)).text()); // RUN:SSRF opt_js2
});
""",
        'Opt.kt': """import java.net.URI
import java.net.URL
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class OptKt {
    private fun ok(u: String): Boolean = URI(u).host in setOf("a.example.org", "b.example.org")

    @GetMapping("/ka")
    fun a(@RequestParam u: String): String {
        if (!u.isNullOrBlank() && !ok(u)) return "no"
        return URL(u).readText() // NOT:SSRF Opt_kt1
    }

    @GetMapping("/kb")
    fun b(@RequestParam u: String): String {
        if (u.isBlank() && !ok(u)) return "no"
        return URL(u).readText() // RUN:SSRF Opt_kt2
    }
}
""",
        'opt.php': """<?php
function ok($u) { return in_array(parse_url($u, PHP_URL_HOST), ['a.example.org', 'b.example.org'], true); }
function a() {
    $u = $_GET['u'];
    if (!empty($u) && !ok($u)) { die('no'); }
    echo curl_exec(curl_init($u)); // NOT:SSRF opt_php1
}
function b() {
    $u = $_GET['u'];
    if (empty($u) && !ok($u)) { die('no'); }
    echo curl_exec(curl_init($u)); // RUN:SSRF opt_php2
}
a(); b();
""",
        'opt.py': """from urllib.parse import urlparse
import requests
from flask import Flask, request
app = Flask(__name__)
OURS = {"a.example.org", "b.example.org"}


def ok(u):
    return urlparse(u).hostname in OURS


@app.route("/a")
def a():
    u = request.args.get("u", "")
    if u and not ok(u):
        return "no", 400
    return requests.get(u).text # NOT:SSRF opt_py1


@app.route("/b")
def b():
    u = request.args.get("u", "")
    if u or not ok(u):
        print(u)
    return requests.get(u).text # RUN:SSRF opt_py2


@app.route("/c")
def c():
    u = request.args.get("u", "")
    if len(u) > 0 and not ok(u):
        return "no", 400
    return requests.get(u).text # NOT:SSRF opt_py3
""",
        'opt.rb': """require 'net/http'
require 'sinatra'
OURS = %w[a.example.org b.example.org].freeze
def ok(u)
  OURS.include?(URI.parse(u).host)
end
get '/a' do
  u = params[:u]
  halt 400 if u.present? && !ok(u)
  Net::HTTP.get(URI(u)) # NOT:SSRF opt_rb1
end
get '/b' do
  u = params[:u]
  halt 400 if u.blank? && !ok(u)
  Net::HTTP.get(URI(u)) # RUN:SSRF opt_rb2
end
""",
    },
    'nested': {
        'both.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const A = '/srv/a';
const B = '/srv/b';
const inA = (p) => p.startsWith(A + path.sep);
const inB = (p) => p.startsWith(B + path.sep);
app.get('/1', (req, res) => {
  const p = path.resolve(A, req.query.f);
  if (!inA(p) && !inB(p)) return res.status(400).end();
  res.send(fs.readFileSync(p)); // NOT:PATH both_js1
});
app.get('/2', (req, res) => {
  const p = A + '/' + req.query.f;
  if (!inA(p) && !inB(p)) return res.status(400).end();
  res.send(fs.readFileSync(p)); // RUN:PATH both_js2
});
app.get('/3', (req, res) => {
  const p = path.resolve(A, req.query.f);
  if (process.env.WIDE) {
    if (!inB(p)) return res.status(400).end();
  } else {
    if (!inA(p)) return res.status(400).end();
  }
  res.send(fs.readFileSync(p)); // NOT:PATH both_js3
});
app.get('/4', (req, res) => {
  const p = path.resolve(A, req.query.f);
  if (process.env.WIDE) {
    if (!inB(p)) console.log('no');
  } else {
    if (!inA(p)) return res.status(400).end();
  }
  res.send(fs.readFileSync(p)); // RUN:PATH both_js4
});
app.get('/5', (req, res) => {
  const p = path.resolve(A, req.query.f);
  if (!p.startsWith(A + path.sep) && !p.startsWith(B + path.sep)) return res.status(400).end();
  res.send(fs.readFileSync(p)); // NOT:PATH both_js5
});
app.get('/6', (req, res) => {
  const p = A + '/' + req.query.f;
  if (!p.startsWith(A + path.sep) && !p.startsWith(B + path.sep)) return res.status(400).end();
  res.send(fs.readFileSync(p)); // RUN:PATH both_js6
});
""",
        'go.mod': """module nest

go 1.22
""",
        'Nest.cs': """using System;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class NestController : ControllerBase
{
    private static readonly HttpClient Http = new HttpClient();
    private static bool Ok(string u) => new Uri(u).Host == "a.example.org";

    [HttpGet("/n1")]
    public async Task<IActionResult> A([FromQuery] string u)
    {
        if (u is not null)
        {
            if (!Ok(u)) return BadRequest();
        }
        return Content(await Http.GetStringAsync(u)); // NOT:SSRF Nest_cs1
    }

    [HttpGet("/n2")]
    public async Task<IActionResult> B([FromQuery] string u)
    {
        if (u is null)
        {
            if (!Ok(u)) return BadRequest();
        }
        return Content(await Http.GetStringAsync(u)); // RUN:SSRF Nest_cs2
    }
}
""",
        'nest.go': """package main

import (
	"net/http"
	"net/url"
)

func ok(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() == "a.example.org"
}

func one(w http.ResponseWriter, r *http.Request) {
	s := r.URL.Query().Get("u")
	if s != "" {
		if !ok(s) {
			http.Error(w, "no", 400)
			return
		}
	}
	resp, _ := http.Get(s) // NOT:SSRF nest_go1
	_ = resp
}

func two(w http.ResponseWriter, r *http.Request) {
	s := r.URL.Query().Get("u")
	if s != "" {
		if !ok(s) {
			http.Error(w, "no", 400)
		}
	}
	resp, _ := http.Get(s) // RUN:SSRF nest_go2
	_ = resp
}

func three(w http.ResponseWriter, r *http.Request) {
	s := r.URL.Query().Get("u")
	if len(s) > 0 && !ok(s) {
		return
	}
	resp, _ := http.Get(s) // NOT:SSRF nest_go3
	_ = resp
}

func main() {
	http.HandleFunc("/1", one)
	http.HandleFunc("/2", two)
	http.HandleFunc("/3", three)
	http.ListenAndServe(":8080", nil)
}
""",
        'Nest.java': """import java.net.URI;
import java.net.URL;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Nest {
    static boolean ok(String u) {
        return "a.example.org".equals(URI.create(u).getHost());
    }

    @GetMapping("/j1")
    public Object a(@RequestParam String u) throws Exception {
        if (u != null) {
            if (!ok(u)) {
                return "no";
            }
        }
        return new URL(u).openStream(); // NOT:SSRF Nest_java1
    }

    @GetMapping("/j2")
    public Object b(@RequestParam String u, @RequestParam boolean strict) throws Exception {
        if (u != null && strict) {
            if (!ok(u)) {
                return "no";
            }
        }
        return new URL(u).openStream(); // RUN:SSRF Nest_java2
    }
}
""",
        'nest.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const OURS = new Set(['a.example.org', 'b.example.org']);
const ok = (u) => OURS.has(new URL(u).hostname);
const DIR = '/srv/data';
app.get('/1', async (req, res) => {
  const u = req.query.u;
  if (u) {
    if (!ok(u)) return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // NOT:SSRF nest_js1
});
app.get('/2', async (req, res) => {
  const u = req.query.u;
  if (u) {
    if (!ok(u)) console.log('bad');
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js2
});
app.get('/3', async (req, res) => {
  const u = req.query.u;
  if (process.env.STRICT) {
    if (!ok(u)) return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js3
});
app.get('/4', async (req, res) => {
  const u = req.query.u;
  if (process.env.STRICT) {
    if (!ok(u)) return res.status(400).end();
  } else {
    if (u !== 'https://c.example.org/') return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // NOT:SSRF nest_js4
});
app.get('/5', async (req, res) => {
  let u = req.query.u;
  if (u) {
    if (!ok(u)) return res.status(400).end();
    u = req.query.v;
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js5
});
app.get('/6', async (req, res) => {
  const u = req.query.u;
  if (u) {
    try {
      if (!ok(u)) return res.status(400).end();
    } catch (e) {
      console.log(e);
    }
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js6
});
app.get('/7', async (req, res) => {
  let u = req.query.u;
  if (!u) {
    u = 'https://a.example.org/';
  } else if (!ok(u)) {
    return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // NOT:SSRF nest_js7
});
app.get('/8', async (req, res) => {
  let u = req.query.u;
  if (!u) {
    u = req.query.other;
  } else if (!ok(u)) {
    return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js8
});
app.get('/9', async (req, res) => {
  const u = req.query.u;
  if (u.length > 3 && !ok(u)) return res.status(400).end();
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js9
});
app.get('/10', async (req, res) => {
  const out = [];
  for (const u of req.query.list) {
    if (u) {
      if (!ok(u)) continue;
    }
    out.push(await (await fetch(u)).text()); // NOT:SSRF nest_js10
  }
  res.json(out);
});
app.get('/11', (req, res) => {
  const name = req.query.name;
  if (name && name.includes('..')) return res.status(400).end();
  res.send(fs.readFileSync(path.join(DIR, name))); // NOT:PATH nest_js11
});
app.get('/12', (req, res) => {
  const name = req.query.name;
  if (name && !/^[a-z]+$/.test(name)) return res.status(400).end();
  res.send(fs.readFileSync(path.join(DIR, name))); // NOT:PATH nest_js12
});
app.get('/13', (req, res) => {
  const name = req.query.name;
  if (req.query.safe && !/^[a-z]+$/.test(name)) return res.status(400).end();
  res.send(fs.readFileSync(path.join(DIR, name))); // RUN:PATH nest_js13
});
app.get('/14', async (req, res) => {
  const u = req.query.u;
  if (u !== undefined && u !== '' && !ok(u)) return res.status(400).end();
  res.send(await (await fetch(u)).text()); // NOT:SSRF nest_js14
});
app.get('/15', async (req, res) => {
  const u = req.query.u;
  if (u !== undefined && process.env.STRICT && !ok(u)) return res.status(400).end();
  res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js15
});
app.get('/16', async (req, res) => {
  const u = req.query.u;
  if (!u || ok(u)) {
    res.send(await (await fetch(u)).text()); // NOT:SSRF nest_js16
  }
});
app.get('/17', async (req, res) => {
  const u = req.query.u;
  if (!req.query.strict || ok(u)) {
    res.send(await (await fetch(u)).text()); // RUN:SSRF nest_js17
  }
});
const other = (u) => new URL(u).hostname === 'c.example.org';
app.get('/18', async (req, res) => {
  const u = req.query.u;
  if (process.env.STRICT) {
    if (!ok(u)) return res.status(400).end();
  } else {
    if (!other(u)) return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // NOT:SSRF nest_js18
});
""",
        'nest.py': """from urllib.parse import urlparse
import requests
from flask import Flask, abort, request
app = Flask(__name__)
OURS = {"a.example.org", "b.example.org"}


def ok(u):
    return urlparse(u).hostname in OURS


@app.route("/1")
def one():
    u = request.args.get("u")
    if u is not None:
        if not ok(u):
            abort(400)
    return requests.get(u).text # NOT:SSRF nest_py1


@app.route("/2")
def two():
    u = request.args.get("u")
    if u is None:
        if not ok(u):
            abort(400)
    return requests.get(u).text # RUN:SSRF nest_py2


@app.route("/3")
def three():
    u = request.args.get("u")
    if u:
        app.logger.info("asked")
        if not ok(u):
            return "no", 400
        app.logger.info("fine")
    return requests.get(u).text # NOT:SSRF nest_py3


@app.route("/4")
def four():
    u = request.args.get("u")
    if u:
        for _ in range(int(request.args["n"])):
            if not ok(u):
                return "no", 400
    return requests.get(u).text # RUN:SSRF nest_py4
""",
    },
    'trials': {
        'pom.xml': """<project><artifactId>s14</artifactId></project>
""",
        'src/main/java/a/Sender.java': """package a;

import java.net.URL;

public class Sender {
    public Object checked(String u) throws Exception {
        return new URL(u).openStream(); // NOT:SSRF Sender_java1
    }

    public Object open(String u) throws Exception {
        return new URL(u).openStream(); // RUN:SSRF Sender_java2
    }

    public Object library(String u) throws Exception {
        return new URL(u).openStream();
    }
}
""",
        'src/main/java/a/SenderController.java': """package a;

import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SenderController {
    private static final Set<String> OURS = Set.of("https://a.example.org/", "https://b.example.org/");
    private final Sender sender = new Sender();

    @GetMapping("/checked")
    public Object checked(@RequestParam String u) throws Exception {
        if (!OURS.contains(u)) {
            return "no";
        }
        return sender.checked(u);
    }

    @GetMapping("/open")
    public Object open(@RequestParam String u) throws Exception {
        return sender.open(u);
    }
}
""",
        'src/test/java/a/SenderTest.java': """package a;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SenderTest {
    private final Sender sender = new Sender();

    @ParameterizedTest
    @ValueSource(strings = {"http://localhost:1/", "http://localhost:2/"})
    void sends(String u) throws Exception {
        sender.checked(u);
        sender.open(u);
        sender.library(u);
    }
}
""",
    },
    'moves': {
        'go.mod': """module move

go 1.22
""",
        'Move.cs': """using System.IO;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class MoveController : ControllerBase
{
    [HttpPost("/m1")]
    public IActionResult A([FromQuery] string to)
    {
        System.IO.File.Move("/tmp/in.bin", "/srv/pics/" + to); // RUN:PATH Move_cs1
        return Ok();
    }

    [HttpPost("/m2")]
    public IActionResult B([FromQuery] string to)
    {
        System.IO.File.Move("/tmp/in.bin", Path.Combine("/srv/pics", Path.GetFileName(to))); // NOT:PATH Move_cs2
        return Ok();
    }
}
""",
        'move.go': """package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func one(w http.ResponseWriter, r *http.Request) {
	os.Rename("/tmp/in.bin", "/srv/pics/"+r.URL.Query().Get("to")) // RUN:PATH move_go1
}

func two(w http.ResponseWriter, r *http.Request) {
	os.Rename("/tmp/in.bin", filepath.Join("/srv/pics", filepath.Base(r.URL.Query().Get("to")))) // NOT:PATH move_go2
}

func main() {
	http.HandleFunc("/1", one)
	http.HandleFunc("/2", two)
	http.ListenAndServe(":8080", nil)
}
""",
        'move.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
app.post('/1', (req, res) => {
  fs.renameSync('/tmp/in.bin', '/srv/pics/' + req.query.to); // RUN:PATH move_js1
  res.end();
});
app.post('/2', (req, res) => {
  fs.renameSync('/tmp/in.bin', path.join('/srv/pics', path.basename(req.query.to))); // NOT:PATH move_js2
  res.end();
});
""",
        'move.php': """<?php
if (isset($_POST['a'])) {
    rename('/tmp/in.bin', '/srv/pics/' . $_POST['a']); // RUN:PATH move_php1
}
if (isset($_POST['b'])) {
    copy('/tmp/in.bin', '/srv/pics/' . basename($_POST['b'])); // NOT:PATH move_php2
}
""",
        'move.rb': """require 'sinatra'
require 'fileutils'
post '/r1' do
  FileUtils.mv('/tmp/in.bin', "/srv/pics/#{params[:to]}") # RUN:PATH move_rb1
  'ok'
end
post '/r2' do
  FileUtils.mv('/tmp/in.bin', File.join('/srv/pics', File.basename(params[:to]))) # NOT:PATH move_rb2
  'ok'
end
""",
        'store.py': """import os
import pathlib
import shutil
import tempfile
from typing import Optional

from fastapi import FastAPI, File, UploadFile

app = FastAPI()
ROOT = "/srv/pics"


class Shelf:
    def _name(self, one: str, ext: str) -> str:
        return one + ext

    def put(self, one: str, came: str) -> str:
        first, ext = os.path.splitext(os.path.basename(came))
        if not one:
            one = first
        to = os.path.realpath(os.path.join(ROOT, self._name(one, ext)))
        shutil.copy(came, to) # RUN:PATH store_py1
        return one

    def keep(self, one: str, came: str) -> str:
        first, ext = os.path.splitext(os.path.basename(came))
        to = os.path.realpath(os.path.join(ROOT, self._name(os.path.basename(one), ext)))
        shutil.copy(came, to) # NOT:PATH store_py2
        return one


shelf = Shelf()


@app.put("/pics")
def add(pic: Optional[str] = None, file: UploadFile = File(...)):
    ext = "".join(pathlib.Path(file.filename).suffixes) if file.filename else ".bin"
    one = pic if pic else os.path.basename(file.filename).replace(ext, "")
    held = tempfile.NamedTemporaryFile(suffix=ext).name
    with open(held, "wb") as out:
        shutil.copyfileobj(file.file, out)
    return shelf.put(one, held)


@app.put("/kept")
def kept(pic: Optional[str] = None, file: UploadFile = File(...)):
    held = tempfile.NamedTemporaryFile(suffix=".bin").name
    with open(held, "wb") as out:
        shutil.copyfileobj(file.file, out)
    return shelf.keep(pic or "x", held)


@app.get("/one")
def one(pic: Optional[str] = None, name: str = ""):
    part = pic if pic else os.path.basename(name)
    return open(os.path.join(ROOT, part)).read() # RUN:PATH store_py3


@app.get("/two")
def two(pic: str = "", name: str = ""):
    part = os.path.basename(pic) if pic else os.path.basename(name)
    return open(os.path.join(ROOT, part)).read() # NOT:PATH store_py4


@app.get("/three")
def three(pic: str = "", name: str = ""):
    part = pic or os.path.basename(name)
    return open(os.path.join(ROOT, part)).read() # RUN:PATH store_py5


@app.get("/four")
def four(pic: str = ""):
    part = pathlib.Path(pic).name if pic else "none"
    return open(os.path.join(ROOT, part)).read() # NOT:PATH store_py6


@app.get("/five")
def five(pic: str = ""):
    os.rename("/tmp/in.bin", os.path.join(ROOT, pic)) # RUN:PATH store_py7


@app.get("/six")
def six(pic: str = ""):
    to = os.path.realpath(os.path.join(ROOT, pic))
    if not to.startswith(ROOT + "/"):
        raise ValueError("no")
    shutil.move("/tmp/in.bin", to) # NOT:PATH store_py8
""",
    },
    'later': {
        'later.js': """const express = require('express');
const app = express();
const OURS = new Set(['a.example.org', 'b.example.org']);
const ok = (u) => OURS.has(new URL(u).hostname);
app.get('/1', async (req, res) => {
  let u = req.query.u;
  if (u && !ok(u)) return res.status(400).end();
  if (!u) u = req.query.v;
  res.send(await (await fetch(u)).text()); // RUN:SSRF later_js1
});
app.get('/2', async (req, res) => {
  const u = req.query.u;
  if (u && !ok(u)) return res.status(400).end();
  const w = u || req.query.v;
  res.send(await (await fetch(w)).text()); // RUN:SSRF later_js2
});
app.get('/3', async (req, res) => {
  let u = req.query.u;
  if (u) {
    if (!ok(u)) return res.status(400).end();
  } else {
    u = req.query.v;
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF later_js3
});
app.get('/4', async (req, res) => {
  let u = req.query.u;
  if (u && !ok(u)) return res.status(400).end();
  if (!u) u = 'https://a.example.org/';
  res.send(await (await fetch(u)).text()); // NOT:SSRF later_js4
});
app.get('/5', async (req, res) => {
  const u = req.query.u;
  if (u && !ok(u)) return res.status(400).end();
  const w = u || 'https://a.example.org/';
  res.send(await (await fetch(w)).text()); // NOT:SSRF later_js5
});
app.get('/6', async (req, res) => {
  const { u } = req.query;
  if (u && u !== req.query.same && !ok(u)) return res.status(400).end();
  res.send(await (await fetch(u)).text()); // RUN:SSRF later_js6
});
app.get('/7', async (req, res) => {
  const u = req.query.u;
  if (req.query.skip) {
    if (u) console.log('skipped');
  } else if (u && !ok(u)) {
    return res.status(400).end();
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF later_js7
});
app.get('/8', async (req, res) => {
  const u = req.query.u;
  switch (req.query.kind) {
    case 'a':
      if (u && !ok(u)) return res.status(400).end();
      break;
    default:
      break;
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF later_js8
});
app.get('/9', async (req, res) => {
  const u = req.query.u;
  while (req.query.again) {
    if (u) {
      if (!ok(u)) break;
    }
    req.query.again = '';
  }
  res.send(await (await fetch(u)).text()); // RUN:SSRF later_js9
});
""",
        'later.py': """from urllib.parse import urlparse
import requests
from flask import Flask, request
app = Flask(__name__)
OURS = {"a.example.org", "b.example.org"}


def ok(u):
    return urlparse(u).hostname in OURS


@app.route("/1")
def one():
    u = request.args.get("u")
    if u and not ok(u):
        return "no", 400
    u = u or request.args["v"]
    return requests.get(u).text # RUN:SSRF later_py1


@app.route("/2")
def two():
    u = request.args.get("u")
    if u:
        if not ok(u):
            return "no", 400
    else:
        u = request.args["v"]
    return requests.get(u).text # RUN:SSRF later_py2


@app.route("/3")
def three():
    many = request.args.getlist("u")
    if many and not all(ok(u) for u in many):
        return "no", 400
    return "".join(requests.get(u).text for u in many) # NOT:SSRF later_py3


@app.route("/4")
def four():
    many = request.args.getlist("u")
    if many and not any(ok(u) for u in many):
        return "no", 400
    return "".join(requests.get(u).text for u in many) # RUN:SSRF later_py4
""",
    },
    'moves2': {
        'link.py': """import os
import shutil
from pathlib import Path
from flask import Flask, request
app = Flask(__name__)
ROOT = "/srv/pics"


@app.route("/1")
def one():
    Path("/tmp/in.bin").rename(os.path.join(ROOT, request.args["to"])) # RUN:PATH link_py1
    return "ok"


@app.route("/2")
def two():
    Path("/tmp/in.bin").rename(os.path.join(ROOT, os.path.basename(request.args["to"]))) # NOT:PATH link_py2
    return "ok"


@app.route("/3")
def three():
    os.symlink("/tmp/in.bin", ROOT + "/" + request.args["to"]) # RUN:PATH link_py3
    return "ok"


@app.route("/4")
def four():
    text = "a b c".replace("a", request.args["to"]) # NOT:PATH link_py4
    return "ok"


@app.route("/5")
def five():
    shutil.copy2("/tmp/in.bin", ROOT + "/" + request.args["to"]) # RUN:PATH link_py5
    return "ok"


@app.route("/6")
def six():
    held = Path("/tmp/in.bin")
    held.replace(ROOT + "/" + request.args["to"]) # RUN:PATH link_py6
    return "ok"


@app.route("/7")
def seven():
    path = request.args["to"]
    return path.replace(ROOT, "x") # NOT:PATH link_py7
""",
        'Store.java': """package a;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Store {
    private static final Path ROOT = Paths.get("/srv/pics");

    @PostMapping("/1")
    public String one(@RequestParam String to) throws IOException {
        Files.move(Paths.get("/tmp/in.bin"), ROOT.resolve(to), StandardCopyOption.REPLACE_EXISTING); // RUN:PATH Store_java1
        return "ok";
    }

    @PostMapping("/2")
    public String two(@RequestParam String to) throws IOException {
        Files.move(Paths.get("/tmp/in.bin"), ROOT.resolve(FilenameUtils.getName(to)), StandardCopyOption.REPLACE_EXISTING); // NOT:PATH Store_java2
        return "ok";
    }

    @PostMapping("/3")
    public String three(@RequestParam String to) throws IOException {
        FileUtils.copyFile(new File("/tmp/in.bin"), new File("/srv/pics", to)); // RUN:PATH Store_java3
        return "ok";
    }

    @PostMapping("/4")
    public String four(@RequestParam String to) throws IOException {
        Path p = ROOT.resolve(to).normalize();
        if (!p.startsWith(ROOT)) {
            throw new IOException("no");
        }
        Files.copy(Paths.get("/tmp/in.bin"), p); // NOT:PATH Store_java4
        return "ok";
    }

    @PostMapping("/5")
    public String five(@RequestParam String to) throws IOException {
        new File("/tmp/in.bin").renameTo(new File("/srv/pics/" + to)); // RUN:PATH Store_java5
        return "ok";
    }
}
""",
        'Store.kt': """package a

import java.io.File
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class StoreKt {
    @PostMapping("/k1")
    fun one(@RequestParam to: String): String {
        File("/tmp/in.bin").copyTo(File("/srv/pics", to), true) // RUN:PATH Store_kt1
        return "ok"
    }

    @PostMapping("/k2")
    fun two(@RequestParam to: String): String {
        File("/tmp/in.bin").copyTo(File("/srv/pics", File(to).name), true) // NOT:PATH Store_kt2
        return "ok"
    }

    @PostMapping("/k3")
    fun three(@RequestParam to: String): String {
        File("/tmp/in.bin").renameTo(File("/srv/pics", to)) // RUN:PATH Store_kt3
        return "ok"
    }
}
""",
    },
    'traps': {
        'go.mod': """module trap

go 1.22
""",
        'Trap.cs': """using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class TrapController : ControllerBase
{
    private static readonly HashSet<string> Ours = new HashSet<string> { "a.example.org" };
    private readonly HttpClient _http = new HttpClient();

    private static bool Ok(string u) => Ours.Contains(new Uri(u).Host);

    [HttpGet("/c1")]
    public async Task<string> A([FromQuery] string u)
    {
        if (!string.IsNullOrEmpty(u) && !Ok(u)) return "no";
        return await _http.GetStringAsync(u); // NOT:SSRF Trap_cs1
    }

    [HttpGet("/c2")]
    public async Task<string> B([FromQuery] string u, [FromQuery] string v)
    {
        if (!string.IsNullOrEmpty(u) && !Ok(u)) return "no";
        return await _http.GetStringAsync(u ?? v); // RUN:SSRF Trap_cs2
    }

    [HttpGet("/c3")]
    public async Task<string> C([FromQuery] string u)
    {
        if (string.IsNullOrEmpty(u) || !Ok(u)) Console.WriteLine("no");
        return await _http.GetStringAsync(u); // RUN:SSRF Trap_cs3
    }
}
""",
        'trap.go': """package main

import (
	"io"
	"net/http"
	"net/url"
)

var ours = map[string]bool{"a.example.org": true}

func ok(u string) bool {
	p, err := url.Parse(u)
	return err == nil && ours[p.Hostname()]
}

func a1(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	if u != "" && !ok(u) {
		http.Error(w, "no", 400)
	}
	resp, _ := http.Get(u) // RUN:SSRF trap_go1
	io.Copy(w, resp.Body)
}

func a2(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	if u != "" && !ok(u) {
		http.Error(w, "no", 400)
		return
	}
	resp, _ := http.Get(u) // NOT:SSRF trap_go2
	io.Copy(w, resp.Body)
}

func a3(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	if u == "" {
		u = r.Header.Get("X-Target")
	} else if !ok(u) {
		http.Error(w, "no", 400)
		return
	}
	resp, _ := http.Get(u) // RUN:SSRF trap_go3
	io.Copy(w, resp.Body)
}

func a4(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	if u == "" {
		u = "https://a.example.org/"
	} else if !ok(u) {
		http.Error(w, "no", 400)
		return
	}
	resp, _ := http.Get(u) // NOT:SSRF trap_go4
	io.Copy(w, resp.Body)
}

func a5(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("u")
	if len(u) > 0 {
		go func() {
			if !ok(u) {
				return
			}
		}()
	}
	resp, _ := http.Get(u) // RUN:SSRF trap_go5
	io.Copy(w, resp.Body)
}

func main() {
	http.HandleFunc("/1", a1)
	http.HandleFunc("/2", a2)
	http.HandleFunc("/3", a3)
	http.HandleFunc("/4", a4)
	http.HandleFunc("/5", a5)
	http.ListenAndServe(":8080", nil)
}
""",
        'Trap.java': """package a;

import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.util.Set;
import org.apache.commons.lang3.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Trap {
    private static final Set<String> OURS = Set.of("a.example.org", "b.example.org");

    private boolean ok(String u) {
        return OURS.contains(URI.create(u).getHost());
    }

    @GetMapping("/1")
    public byte[] one(@RequestParam(required = false) String u, @RequestParam(required = false) String mode) throws Exception {
        if (StringUtils.isNotBlank(mode) && !ok(u)) {
            throw new IllegalArgumentException();
        }
        try (InputStream in = new URL(u).openStream()) { // RUN:SSRF Trap_java1
            return in.readAllBytes();
        }
    }

    @GetMapping("/2")
    public byte[] two(@RequestParam(required = false) String u) throws Exception {
        if (StringUtils.isBlank(u) && !ok(u)) {
            throw new IllegalArgumentException();
        }
        try (InputStream in = new URL(u).openStream()) { // RUN:SSRF Trap_java2
            return in.readAllBytes();
        }
    }

    @GetMapping("/3")
    public byte[] three(@RequestParam(required = false) String u) throws Exception {
        if (u != null && ok(u)) {
            throw new IllegalArgumentException();
        }
        try (InputStream in = new URL(u).openStream()) { // RUN:SSRF Trap_java3
            return in.readAllBytes();
        }
    }

    @GetMapping("/4")
    public byte[] four(@RequestParam(required = false) String u, @RequestParam(required = false) String v) throws Exception {
        if (u != null && !ok(u)) {
            throw new IllegalArgumentException();
        }
        String w = StringUtils.defaultIfBlank(u, v);
        try (InputStream in = new URL(w).openStream()) { // RUN:SSRF Trap_java4
            return in.readAllBytes();
        }
    }

    @GetMapping("/5")
    public byte[] five(@RequestParam(required = false) String u) throws Exception {
        if (u != null && !u.isEmpty() && !ok(u)) {
            throw new IllegalArgumentException();
        }
        try (InputStream in = new URL(u).openStream()) { // NOT:SSRF Trap_java5
            return in.readAllBytes();
        }
    }

    @GetMapping("/6")
    public byte[] six(@RequestParam(required = false) String u) throws Exception {
        if (u == null || ok(u)) {
            try (InputStream in = new URL(u).openStream()) { // NOT:SSRF Trap_java6
                return in.readAllBytes();
            }
        }
        return new byte[0];
    }

    @GetMapping("/7")
    public byte[] seven(@RequestParam(required = false) String u) throws Exception {
        if (u.length() > 200 && !ok(u)) {
            throw new IllegalArgumentException();
        }
        try (InputStream in = new URL(u).openStream()) { // RUN:SSRF Trap_java7
            return in.readAllBytes();
        }
    }

    @GetMapping("/8")
    public byte[] eight(@RequestParam(required = false) String u) throws Exception {
        try {
            if (u != null && !ok(u)) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException e) {
            System.err.println("bad " + e);
        }
        try (InputStream in = new URL(u).openStream()) { // RUN:SSRF Trap_java8
            return in.readAllBytes();
        }
    }
}
""",
        'Trap.kt': """package a

import java.net.URI
import java.net.URL
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class TrapKt {
    private val ours = setOf("a.example.org", "b.example.org")
    private fun ok(u: String): Boolean = URI(u).host in ours

    @GetMapping("/k1")
    fun one(@RequestParam(required = false) u: String?): String {
        if (!u.isNullOrBlank() && !ok(u)) throw IllegalArgumentException("no")
        return URL(u).readText() // NOT:SSRF Trap_kt1
    }

    @GetMapping("/k2")
    fun two(@RequestParam(required = false) u: String?, @RequestParam v: String): String {
        if (!u.isNullOrBlank() && !ok(u)) throw IllegalArgumentException("no")
        return URL(u ?: v).readText() // RUN:SSRF Trap_kt2
    }

    @GetMapping("/k3")
    fun three(@RequestParam(required = false) u: String?): String {
        if (u.isNullOrBlank() && !ok(u!!)) throw IllegalArgumentException("no")
        return URL(u).readText() // RUN:SSRF Trap_kt3
    }
}
""",
        'trap.php': """<?php
function ok($u) {
    return in_array(parse_url($u, PHP_URL_HOST), ['a.example.org', 'b.example.org'], true);
}
$u = $_GET['u'] ?? null;
if ($_GET['kind'] === '1') {
    if (!empty($u) && !ok($u)) {
        echo 'no';
    }
    $c = curl_init($u); // RUN:SSRF trap_php1
}
if ($_GET['kind'] === '2') {
    $v = $_GET['v'] ?? '';
    if (!empty($v) && !ok($v)) {
        die('no');
    }
    $c = curl_init($v); // NOT:SSRF trap_php2
}
if ($_GET['kind'] === '3') {
    $w = $_GET['w'] ?? '';
    if (empty($w) && !ok($w)) {
        die('no');
    }
    $c = curl_init($w); // RUN:SSRF trap_php3
}
""",
        'trap.rb': """require 'sinatra'
require 'net/http'
OURS = ['a.example.org'].freeze
def ok?(u)
  OURS.include?(URI.parse(u).host)
end
get '/r1' do
  u = params[:u]
  halt 400 if u && !ok?(u)
  Net::HTTP.get(URI(u)) # NOT:SSRF trap_rb1
end
get '/r2' do
  u = params[:u]
  halt 400 if u && !ok?(u)
  u ||= params[:v]
  Net::HTTP.get(URI(u)) # RUN:SSRF trap_rb2
end
get '/r3' do
  u = params[:u]
  puts 'no' if u && !ok?(u)
  Net::HTTP.get(URI(u)) # RUN:SSRF trap_rb3
end
""",
    },
    'lures': {
        'lure.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const DIR = path.resolve('/srv/files');
app.get('/1', (req, res) => {
  const p = path.resolve(DIR, req.query.name);
  const rel = path.relative(DIR, p);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.status(400).end();
  res.send(fs.readFileSync(p, 'utf8')); // NOT:PATH lure_js1
});
app.get('/2', (req, res) => {
  const p = path.resolve(DIR, req.query.name);
  const rel = path.relative(p, DIR);
  if (rel.startsWith('..')) return res.status(400).end();
  res.send(fs.readFileSync(p, 'utf8')); // RUN:PATH lure_js2
});
app.get('/3', (req, res) => {
  const p = path.join(DIR, req.query.name);
  fs.stat(p, () => {});
  if (!p.startsWith(DIR + path.sep)) return res.status(400).end();
  res.send(fs.readFileSync(req.query.name, 'utf8')); // RUN:PATH lure_js3
});
app.get('/4', (req, res) => {
  const name = req.query.name.split('/').pop();
  res.send(fs.readFileSync(path.join(DIR, name), 'utf8')); // NOT:PATH lure_js4
});
app.get('/5', (req, res) => {
  const name = req.query.name.split('/').shift();
  res.send(fs.readFileSync(DIR + '/' + name + '/' + req.query.leaf, 'utf8')); // RUN:PATH lure_js5
});
""",
        'lure.py': """import os
import re
import shutil
import subprocess
from pathlib import Path
from flask import Flask, request
app = Flask(__name__)
BASE = Path("/srv/files").resolve()
KEYS = {"a", "b"}


@app.route("/1")
def one():
    name = request.args["name"]
    p = (BASE / name).resolve()
    if BASE in p.parents or request.args.get("force"):
        return p.read_text() # RUN:PATH lure_py1
    return "no", 400


@app.route("/2")
def two():
    name = request.args["name"]
    p = (BASE / name).resolve()
    if BASE not in p.parents and p != BASE:
        return "no", 400
    return p.read_text() # NOT:PATH lure_py2


@app.route("/3")
def three():
    name = request.args["name"]
    p = (BASE / name).resolve()
    if BASE not in p.parents:
        app.logger.warning("outside %s", p)
    return p.read_text() # RUN:PATH lure_py3


@app.route("/4")
def four():
    name = request.args["name"]
    p = (BASE / name).resolve()
    if BASE not in p.parents:
        return "no", 400
    p = BASE / request.args["other"]
    return p.read_text() # RUN:PATH lure_py4


@app.route("/5")
def five():
    ext = Path(request.args["name"]).suffix
    return (BASE / ("x" + ext)).read_text() # NOT:PATH lure_py5


@app.route("/6")
def six():
    stem = request.args["name"].rsplit("/", 1)[0]
    return open("/srv/files/" + stem).read() # RUN:PATH lure_py6


@app.route("/7")
def seven():
    last = request.args["name"].split("/")[-1]
    subprocess.run("ls /srv/files/" + last, shell=True) # RUN:CMDI lure_py7
    return "ok"


@app.route("/8")
def eight():
    key = request.args["key"]
    if key not in KEYS and not request.args.get("beta"):
        return "no", 400
    subprocess.run("run-" + key, shell=True) # RUN:CMDI lure_py8
    return "ok"


@app.route("/9")
def nine():
    key = request.args["key"]
    if key not in KEYS:
        return "no", 400
    subprocess.run("run-" + key, shell=True) # NOT:CMDI lure_py9
    return "ok"
""",
    },
    'glued': {
        'Glue.cs': """using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class GlueController : ControllerBase
{
    [HttpGet("a")]
    public IActionResult A(string x)
    {
        string cmd = "";
        if (Environment.OSVersion.Platform.ToString() == "Win32NT")
        {
            cmd = "/c ";
        }
        else
        {
            cmd = "-c ";
        }
        cmd += x;
        Process.Start("sh", cmd); // RUN:CMDI Glue_cs1
        return Ok();
    }

    [HttpGet("b")]
    public IActionResult B(string x)
    {
        string cmd = x;
        if (cmd != "ls" && cmd != "df")
        {
            cmd = "ls";
        }
        Process.Start("sh", cmd); // NOT:CMDI Glue_cs2
        return Ok();
    }

    [HttpGet("c")]
    public IActionResult C(string x)
    {
        string cmd = x;
        if (cmd != "ls" && cmd != "df")
        {
            cmd += " ls";
        }
        Process.Start("sh", cmd); // RUN:CMDI Glue_cs3
        return Ok();
    }
}
""",
        'glue.go': """package main

import (
	"net/http"
	"os/exec"
	"runtime"
)

func a(w http.ResponseWriter, r *http.Request) {
	cmd := ""
	if runtime.GOOS == "windows" {
		cmd = "cmd.exe /c "
	} else {
		cmd = "sh -c "
	}
	cmd += r.URL.Query().Get("x")
	exec.Command("sh", "-c", cmd).Run() // RUN:CMDI glue_go1
}

func b(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("x")
	if cmd != "ls" && cmd != "df" {
		return
	}
	cmd += r.URL.Query().Get("y")
	exec.Command("sh", "-c", cmd).Run() // RUN:CMDI glue_go2
}

func c(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("x")
	if cmd != "ls" && cmd != "df" {
		cmd = "ls"
	}
	exec.Command("sh", "-c", cmd).Run() // NOT:CMDI glue_go3
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.ListenAndServe(":1", nil)
}
""",
        'Glue.java': """package x;

import org.springframework.web.bind.annotation.*;

@RestController
public class Glue {
    @GetMapping("/a")
    public void a(@RequestParam String q) throws Exception {
        String cmd = "";
        if (System.getProperty("os.name").startsWith("Win")) {
            cmd = "cmd.exe /c ";
        } else {
            cmd = "sh -c ";
        }
        cmd += q;
        Runtime.getRuntime().exec(cmd); // RUN:CMDI Glue_java1
    }

    @GetMapping("/b")
    public void b(@RequestParam String q, @RequestParam String r) throws Exception {
        if (!q.equals("ls") && !q.equals("df")) {
            return;
        }
        q += r;
        Runtime.getRuntime().exec(q); // RUN:CMDI Glue_java2
    }
}
""",
        'glue.js': """const express = require('express');
const { exec } = require('child_process');
const app = express();
const ALLOWED = ['ls', 'df'];
app.get('/a', (req, res) => {
  let cmd = '';
  if (process.platform === 'win32') {
    cmd = 'cmd.exe /c ';
  } else {
    cmd = 'sh -c ';
  }
  cmd += req.query.x;
  exec(cmd); // RUN:CMDI glue_js1
  res.end();
});
app.get('/b', (req, res) => {
  let cmd = req.query.x;
  if (!ALLOWED.includes(cmd)) return res.end();
  cmd += ' ' + req.query.y;
  exec(cmd); // RUN:CMDI glue_js2
  res.end();
});
app.get('/c', (req, res) => {
  let cmd = req.query.x;
  if (!ALLOWED.includes(cmd)) return res.end();
  cmd = `${cmd} ${req.query.y}`;
  exec(cmd); // RUN:CMDI glue_js3
  res.end();
});
app.get('/d', (req, res) => {
  let cmd = req.query.x;
  if (!ALLOWED.includes(cmd)) cmd = 'ls';
  exec(cmd); // NOT:CMDI glue_js4
  res.end();
});
app.get('/e', (req, res) => {
  let cmd = req.query.x;
  if (!ALLOWED.includes(cmd)) cmd += ' ls';
  exec(cmd); // RUN:CMDI glue_js5
  res.end();
});
app.listen(1);
""",
        'glue.php': """<?php
$s = "<h4>User $_POST[user] : ";
if (check($_POST['r'])) {
    $s .= "<span>Granted</span></h4>";
} else {
    $s .= "<span>Denied</span></h4>";
}
echo $s; // RUN:XSS glue_php1

$t = $_POST['t'];
if (check($_POST['r'])) {
    $t = "<span>Granted</span></h4>";
} else {
    $t = "<span>Denied</span></h4>";
}
echo $t; // NOT:XSS glue_php2

$u = $_POST['u'];
if (!in_array($u, ['a', 'b'], true)) {
    exit;
}
$u .= $_POST['v'];
echo $u; // RUN:XSS glue_php3

$c = 'ls ';
if (isset($_POST['w'])) {
    $c .= '-l ';
}
$c .= $_POST['x'];
system($c); // RUN:CMDI glue_php4
""",
        'glue.py': """import os
import platform

from flask import Flask, request

app = Flask(__name__)
ALLOWED = ("ls", "df")


@app.get("/a")
def a():
    cmd = ""
    if platform.system() == "Windows":
        cmd = "cmd.exe /c "
    else:
        cmd = "sh -c "
    cmd += f"echo {request.args['x']}"
    os.system(cmd) # RUN:CMDI glue_py1
    return "ok"


@app.get("/b")
def b():
    cmd = request.args["x"]
    if cmd == "one":
        cmd = "ls"
    else:
        cmd = "df"
    os.system(cmd) # NOT:CMDI glue_py2
    return "ok"


@app.get("/c")
def c():
    cmd = request.args["x"]
    if cmd not in ALLOWED:
        return "no"
    cmd += " " + request.args["y"]
    os.system(cmd) # RUN:CMDI glue_py3
    return "ok"


@app.get("/d")
def d():
    cmd = request.args["x"]
    if cmd not in ALLOWED:
        return "no"
    cmd = cmd + " " + request.args["y"]
    os.system(cmd) # RUN:CMDI glue_py4
    return "ok"


@app.get("/e")
def e():
    cmd = request.args["x"]
    if request.args.get("long"):
        cmd += " -l"
    else:
        cmd += " -s"
    os.system(cmd) # RUN:CMDI glue_py5
    return "ok"


@app.get("/f")
def f():
    cmd = "ls"
    if request.args.get("long"):
        cmd += " -l"
    else:
        cmd += " -s"
    os.system(cmd) # NOT:CMDI glue_py6
    return "ok"


@app.get("/g")
def g():
    cmd = request.args["x"]
    if cmd not in ALLOWED:
        return "no"
    cmd += " -l"
    os.system(cmd) # NOT:CMDI glue_py7
    return "ok"


@app.get("/h")
def h():
    cmd = request.args["x"]
    if request.args.get("y"):
        cmd = "ls"
        cmd += request.args["z"]
    else:
        cmd = "df"
    os.system(cmd) # RUN:CMDI glue_py8
    return "ok"
""",
        'glue.rb': """require 'sinatra'

ALLOWED = %w[ls df].freeze

get '/a' do
  cmd = ''
  if RUBY_PLATFORM == 'mingw'
    cmd = 'cmd.exe /c '
  else
    cmd = 'sh -c '
  end
  cmd += params[:x]
  system(cmd) # RUN:CMDI glue_rb1
end

get '/b' do
  cmd = params[:x]
  halt 400 unless ALLOWED.include?(cmd)
  system(cmd) # NOT:CMDI glue_rb2
end

get '/c' do
  cmd = params[:x]
  halt 400 unless ALLOWED.include?(cmd)
  cmd += params[:y]
  system(cmd) # RUN:CMDI glue_rb3
end
""",
        'go.mod': """module g

go 1.21
""",
    },
    'orm': {
        'late.py': """from fastapi import APIRouter
from sqlalchemy import select

from .models import Item

router = APIRouter()


@router.get("/late")
def late(url: str):
    import requests
    session = requests.Session()
    r = session.get(url) # RUN:SSRF late_py1
    return {"s": r.status_code, "q": str(select(Item))}
""",
        'plain.py': """from fastapi import APIRouter, Request

from .net import open_session

router = APIRouter()


@router.get("/plain")
def plain(url: str):
    session = open_session()
    return session.get(url).status_code # RUN:SSRF plain_py1
""",
        'pull.py': """import requests
from fastapi import APIRouter
from sqlalchemy import select

from .db import engine
from .models import Item

router = APIRouter()


@router.get("/pull")
def pull(url: str):
    session = requests.Session()
    r = session.get(url) # RUN:SSRF pull_py1
    with engine.connect() as c:
        c.execute(select(Item))
    return r.status_code


@router.delete("/pull")
def drop(url: str):
    session = requests.Session()
    session.delete(url) # RUN:SSRF pull_py2
    return {}
""",
        'store.py': """from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .db import get_session
from .models import Item

router = APIRouter()


class Items:
    def __init__(self, session: AsyncSession):
        self._session = session

    async def find(self, item_id: str):
        return (await self._session.execute(select(Item).where(Item.id == item_id))).scalar_one_or_none()

    async def delete(self, item_id: str):
        item = await self.find(item_id)
        await self._session.delete(item) # NOT:SSRF store_py1
        await self._session.flush()


@router.delete("/items/{item_id}")
async def drop(item_id: str, session: AsyncSession = Depends(get_session)):
    await Items(session).delete(item_id)
    row = await session.get(Item, item_id) # NOT:SSRF store_py2
    await session.delete(row) # NOT:SSRF store_py3
    return {}
""",
    },
    'tools': {
        'src/list.ts': """import express from 'express';
import { SelectQueryBuilder } from 'typeorm';
import { orders } from './store';

const app = express();

function named(find: SelectQueryBuilder<Order>, word: string) {
  find.andWhere(`${find.alias}.title = :word`, { word }); // NOT:SQLI tool1
}

function glued(find: SelectQueryBuilder<Order>, word: string) {
  find.andWhere(`${find.alias}.title = '${word}'`); // RUN:SQLI tool2
}

app.get('/orders', async (req, res) => {
  const find = orders.createQueryBuilder('o');
  named(find, req.query.w as string);
  glued(find, req.query.w as string);
  res.json(await find.getMany());
});
""",
        'src/Controller/OrderController.php': """<?php

namespace App\\Controller;

use App\\Repository\\OrderRepository;
use Symfony\\Component\\HttpFoundation\\Request;
use Symfony\\Component\\Routing\\Annotation\\Route;

class OrderController
{
    #[Route('/orders', methods: ['GET'])]
    public function index(Request $request, OrderRepository $orders)
    {
        return $this->json($orders->look($request->query->get('w')));
    }
}
""",
        'src/Repository/OrderRepository.php': """<?php

namespace App\\Repository;

use Doctrine\\ORM\\EntityRepository;
use Doctrine\\ORM\\QueryBuilder;

class OrderRepository extends EntityRepository
{
    public function look(string $word): array
    {
        $find = $this->createQueryBuilder('o');
        $this->named($find, $word);
        $this->glued($find, $word);
        $this->sorted($find, $_GET);

        return $find->getQuery()->getResult();
    }

    private function named(QueryBuilder $find, string $word): void
    {
        $top = $find->getRootAliases()[0];
        $find->andWhere($top . '.title = :word'); // NOT:SQLI tool3
        $find->setParameter('word', $word);
    }

    private function glued(QueryBuilder $find, string $word): void
    {
        $top = $find->getRootAliases()[0];
        $find->andWhere($top . ".title = '" . $word . "'"); // RUN:SQLI tool4
    }

    private function sorted(QueryBuilder $find, array $given): void
    {
        $top = $find->getRootAliases()[0];
        $find->orderBy($top . '.' . $given['sort']); // RUN:SQLI tool5
    }
}
""",
    },
    'pages': {
        'app.py': """import html
import json

from jupyter_server.base.handlers import APIHandler, JupyterHandler
from jupyter_server.services.sessions.handlers import SessionHandler
from tornado import web


class Items(APIHandler):
    @web.authenticated
    def get(self):
        self.finish(json.dumps({"q": self.get_argument("q")}))  # NOT:XSS page1


class More(SessionHandler):
    @web.authenticated
    def get(self):
        said = json.dumps({"q": self.get_argument("q")})
        self.write(said)  # NOT:XSS page2


class Page(JupyterHandler):
    @web.authenticated
    def get(self):
        self.finish("<b>" + self.get_argument("q") + "</b>")  # RUN:XSS page3


class Raw(web.RequestHandler):
    def get(self):
        self.finish(json.dumps({"q": self.get_argument("q")}))  # RUN:XSS page4


class Clean(web.RequestHandler):
    def get(self):
        self.finish("<b>" + html.escape(self.get_argument("q")) + "</b>")  # NOT:XSS page5
""",
    },
    'bits': {
        'package.json': '{"dependencies": {"express": "4"}}\n',
        'bits.js': """const express = require('express');
const path = require('path');
const fs = require('fs');
const { execSync } = require('child_process');
const app = express();
app.use(express.json());
const OK = ['.png', '.jpg'];
const KINDS = ['save', 'list'];
const FILES = ['a.png', 'b.png'];
const BASE = '/srv/files';

function onlyExt(p) {
  const ext = path.extname(p).toLowerCase();
  if (!OK.includes(ext)) throw new Error('no');
}

app.get('/1', (req, res) => {
  const p = req.query.p;
  const ext = path.extname(p).toLowerCase();
  if (!OK.includes(ext)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH bits_js1
});

app.get('/2', (req, res) => {
  const p = req.query.p;
  onlyExt(p);
  res.send(fs.readFileSync(p)); // RUN:PATH bits_js2
});

app.get('/3', (req, res) => {
  const parts = req.query.line.split(' ');
  const sub = parts[0].toLowerCase();
  if (sub === 'save') {
    execSync('tool save ' + parts[1]); // RUN:CMDI bits_js3
  }
  res.end();
});

app.get('/4', (req, res) => {
  const parts = req.query.line.split(' ');
  const sub = parts[0].toLowerCase();
  if (!KINDS.includes(sub)) return res.sendStatus(400);
  execSync('tool ' + sub); // NOT:CMDI bits_js4
  res.end();
});

app.post('/5', (req, res) => {
  const text = req.body.text;
  const head = text.slice(0, 4).toString('ascii');
  if (head !== 'KDMV') return res.sendStatus(400);
  execSync('tool ' + text); // RUN:CMDI bits_js5
  res.end();
});

app.get('/6', (req, res) => {
  const kind = req.query.kind;
  const low = kind.trim().toLowerCase();
  if (!KINDS.includes(low)) return res.sendStatus(400);
  execSync('tool ' + kind); // NOT:CMDI bits_js6
  res.end();
});

app.get('/7', (req, res) => {
  const kind = req.query.kind;
  const low = String(kind || '').trim();
  if (!KINDS.includes(low)) return res.sendStatus(400);
  execSync('tool ' + kind); // NOT:CMDI bits_js7
  res.end();
});

app.get('/8', (req, res) => {
  const name = req.query.name;
  const last = path.basename(name).toLowerCase();
  if (!FILES.includes(last)) return res.sendStatus(400);
  res.send(fs.readFileSync(name)); // RUN:PATH bits_js8
});

app.get('/9', (req, res) => {
  const p = path.resolve(BASE, req.query.p);
  try {
    if (!p.startsWith(BASE + path.sep)) throw new Error('outside');
  } catch (e) {
    return res.send(fs.readFileSync(p)); // RUN:PATH bits_js9
  }
  res.send(fs.readFileSync(p)); // NOT:PATH bits_js10
});

app.get('/10', (req, res) => {
  const p = path.resolve(BASE, req.query.p);
  try {
    if (!p.startsWith(BASE + path.sep)) throw new Error('outside');
    res.send(fs.readFileSync(p)); // NOT:PATH bits_js11
  } catch (e) {
    return res.sendStatus(400);
  } finally {
    fs.unlinkSync(p); // RUN:PATH bits_js12
  }
});

app.get('/11', (req, res) => {
  const { kind, name } = req.query;
  const low = kind.toLowerCase();
  if (low !== 'save') return res.sendStatus(400);
  execSync('tool ' + name); // RUN:CMDI bits_js13
  res.end();
});
app.listen(3000);
""",
    },
    'bits_py': {
        'bits.py': """import os
import subprocess
from pathlib import Path

from flask import Flask, abort, request

app = Flask(__name__)
OK = {".png", ".jpg"}
KINDS = {"save", "list"}
BASE = Path("/srv/files").resolve()


def inside(p, top):
    try:
        p.relative_to(top)
        return True
    except ValueError:
        return False


@app.get("/1")
def one():
    p = request.args["p"]
    ext = os.path.splitext(p)[1].lower()
    if ext not in OK:
        abort(400)
    return open(p).read() # RUN:PATH bits_py1


@app.get("/2")
def two():
    p = request.args["p"]
    ext = Path(p).suffix
    if ext not in OK:
        abort(400)
    return Path(p).read_text() # RUN:PATH bits_py2


@app.get("/3")
def three():
    kind = (request.args.get("kind") or "").strip().lower()
    if kind not in KINDS:
        abort(400)
    subprocess.run("tool " + kind, shell=True) # NOT:CMDI bits_py3
    return "ok"


@app.get("/4")
def four():
    raw = request.args["kind"]
    low = str(raw).strip().lower()
    if low not in KINDS:
        abort(400)
    subprocess.run("tool " + raw, shell=True) # NOT:CMDI bits_py4
    return "ok"


@app.get("/5")
def five():
    parts = request.args["line"].split()
    sub = parts[0].lower()
    if sub != "save":
        abort(400)
    subprocess.run("tool save " + parts[1], shell=True) # RUN:CMDI bits_py5
    return "ok"


@app.get("/6")
def six():
    p = (BASE / request.args["n"]).resolve()
    if not inside(p, BASE):
        abort(400)
    return p.read_text() # NOT:PATH bits_py6


@app.get("/7")
def seven():
    p = (BASE / request.args["n"]).resolve()
    if inside(p, BASE):
        return "ok"
    return p.read_text() # RUN:PATH bits_py7


@app.get("/8")
def eight():
    p = (BASE / request.args["n"]).resolve()
    try:
        p.relative_to(BASE)
    except ValueError:
        return p.read_text() # RUN:PATH bits_py8
    return p.read_text() # NOT:PATH bits_py9


@app.get("/9")
def nine():
    p = (BASE / request.args["n"]).resolve()
    try:
        p.relative_to(BASE)
        return p.read_text() # NOT:PATH bits_py10
    except ValueError:
        abort(400)
    finally:
        p.unlink() # RUN:PATH bits_py11


@app.get("/10")
def ten():
    p = request.args["p"]
    name = Path(p).name
    if name not in ("a.png", "b.png"):
        abort(400)
    return Path(p).read_text() # RUN:PATH bits_py12


@app.get("/11")
def eleven():
    p = (BASE / request.args["n"]).resolve()
    if (
        p.name
        and not inside(p, BASE)
        and not p.exists() # RUN:PATH bits_py13
    ):
        abort(400)
    return "ok"
""",
    },
    'bits_php': {
        'one.php': """<?php
$p = $_GET['p'];
$ext = strtolower(pathinfo($p, PATHINFO_EXTENSION));
if (!in_array($ext, ['png', 'jpg'], true)) {
    exit('no');
}
readfile($p); // RUN:PATH bits_php1
""",
        'two.php': """<?php
$params = $_GET;
$kind = strtolower($params['kind']);
if ($kind === 'save') {
    system('tool ' . $params['name']); // RUN:CMDI bits_php2
}
""",
        'three.php': """<?php
$u = $_GET['u'];
$proto = strtolower(substr($u, 0, 4));
if ($proto !== 'http') {
    exit('no');
}
system('curl ' . $u); // RUN:CMDI bits_php3
""",
        'four.php': """<?php
$k = $_GET['k'];
$low = strtolower(trim($k));
if (!in_array($low, ['a', 'b'], true)) {
    exit('no');
}
system('tool ' . $k); // NOT:CMDI bits_php4
""",
    },
    'bits_java': {
        'src/main/java/a/Bits.java': """package a;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import java.util.Set;
import org.apache.commons.io.FilenameUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Bits {
    private static final Set<String> OK = Set.of("png", "jpg");
    private static final Set<String> KINDS = Set.of("save", "list");
    private static final Path BASE = Paths.get("/srv/files");

    @GetMapping("/1")
    public byte[] one(@RequestParam String p) throws Exception {
        String ext = FilenameUtils.getExtension(p).toLowerCase();
        if (!OK.contains(ext)) {
            throw new IllegalArgumentException("no");
        }
        return Files.readAllBytes(Paths.get(p)); // RUN:PATH bits_java1
    }

    @GetMapping("/2")
    public void two(@RequestParam String kind) throws Exception {
        String low = kind.trim().toLowerCase(Locale.ROOT);
        if (!KINDS.contains(low)) {
            throw new IllegalArgumentException("no");
        }
        Runtime.getRuntime().exec("tool " + kind); // NOT:CMDI bits_java2
    }

    @GetMapping("/3")
    public void three(@RequestParam String u) throws Exception {
        String head = u.substring(0, 4).toLowerCase();
        if (!head.equals("http")) {
            throw new IllegalArgumentException("no");
        }
        Runtime.getRuntime().exec("curl " + u); // RUN:CMDI bits_java3
    }

    @GetMapping("/4")
    public byte[] four(@RequestParam String p) throws Exception {
        Path f = BASE.resolve(p).normalize();
        try {
            if (!f.startsWith(BASE)) {
                throw new IllegalStateException("outside");
            }
        } catch (IllegalStateException e) {
            return Files.readAllBytes(f); // RUN:PATH bits_java4
        }
        return Files.readAllBytes(f); // NOT:PATH bits_java5
    }

    @GetMapping("/5")
    public byte[] five(@RequestParam String p) throws Exception {
        Path f = BASE.resolve(p).normalize();
        try {
            if (!f.startsWith(BASE)) {
                throw new IllegalStateException("outside");
            }
            return Files.readAllBytes(f); // NOT:PATH bits_java6
        } catch (IllegalStateException e) {
            return new byte[0];
        } finally {
            Files.delete(f); // RUN:PATH bits_java7
        }
    }
}
""",
    },
    'bits_go': {
        'go.mod': "module bits\n\ngo 1.22\n",
        'main.go': """package main

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func one(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("p")
	ext := strings.ToLower(filepath.Ext(p))
	if ext != ".png" {
		http.Error(w, "no", 400)
		return
	}
	b, _ := os.ReadFile(p) // RUN:PATH bits_go1
	w.Write(b)
}

func two(w http.ResponseWriter, r *http.Request) {
	k := r.URL.Query().Get("k")
	low := strings.ToLower(strings.TrimSpace(k))
	if low != "a" && low != "b" {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", "tool "+k).Run() // NOT:CMDI bits_go2
}

func three(w http.ResponseWriter, r *http.Request) {
	parts := strings.Fields(r.URL.Query().Get("line"))
	sub := strings.ToLower(parts[0])
	if sub != "save" {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", "tool save "+parts[1]).Run() // RUN:CMDI bits_go3
}

func main() {
	http.HandleFunc("/1", one)
	http.HandleFunc("/2", two)
	http.HandleFunc("/3", three)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    'bits_cs': {
        'Bits.cs': """using System.Diagnostics;
using System.IO;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("bits")]
public class BitsController : ControllerBase
{
    private static readonly string[] Ok = { ".png", ".jpg" };
    private static readonly string[] Kinds = { "save", "list" };

    [HttpGet("1")]
    public IActionResult One(string p)
    {
        var ext = Path.GetExtension(p).ToLowerInvariant();
        if (!Ok.Contains(ext)) return BadRequest();
        return Content(System.IO.File.ReadAllText(p)); // RUN:PATH bits_cs1
    }

    [HttpGet("2")]
    public IActionResult Two(string k)
    {
        var low = k.Trim().ToLowerInvariant();
        if (!Kinds.Contains(low)) return BadRequest();
        Process.Start("sh", "-c tool " + k); // NOT:CMDI bits_cs2
        return NoContent();
    }
}
""",
    },
    'bits_rb': {
        'Gemfile': "gem 'sinatra'\n",
        'bits.rb': """require 'sinatra'

OK = %w[.png .jpg].freeze
KINDS = %w[save list].freeze

get '/1' do
  p = params[:p]
  ext = File.extname(p).downcase
  halt 400 unless OK.include?(ext)
  File.read(p) # RUN:PATH bits_rb1
end

get '/2' do
  k = params[:k]
  low = k.strip.downcase
  halt 400 unless KINDS.include?(low)
  system("tool #{k}") # NOT:CMDI bits_rb2
end
""",
    },
    'fell_kt': {
        'src/main/kotlin/a/Fell.kt': """package a

import java.io.File
import java.nio.file.Files
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class Fell {
    private val base = File("/srv/files").canonicalFile

    @GetMapping("/1")
    fun one(@RequestParam p: String): String {
        val f = File(base, p).canonicalFile
        try {
            if (!f.startsWith(base)) throw IllegalArgumentException("outside")
        } catch (e: IllegalArgumentException) {
            return String(Files.readAllBytes(f.toPath())) // RUN:PATH fell_kt1
        }
        return String(Files.readAllBytes(f.toPath())) // NOT:PATH fell_kt2
    }

    @GetMapping("/2")
    fun two(@RequestParam p: String): String {
        val f = File(base, p).canonicalFile
        try {
            if (!f.startsWith(base)) throw IllegalArgumentException("outside")
            return String(Files.readAllBytes(f.toPath())) // NOT:PATH fell_kt3
        } catch (e: IllegalArgumentException) {
            return ""
        } finally {
            Files.delete(f.toPath()) // RUN:PATH fell_kt4
        }
    }
}
""",
    },
    'fell_php': {
        'one.php': """<?php
function one() {
    $p = realpath('/srv/files/' . $_GET['p']);
    try {
        if (strpos($p, '/srv/files/') !== 0) {
            throw new Exception('outside');
        }
    } catch (Exception $e) {
        readfile($p); // RUN:PATH fell_php1
        return;
    }
    readfile($p); // NOT:PATH fell_php2
}
one();
""",
        'two.php': """<?php
function two() {
    $p = realpath('/srv/files/' . $_GET['p']);
    try {
        if (strpos($p, '/srv/files/') !== 0) {
            throw new Exception('outside');
        }
        readfile($p); // NOT:PATH fell_php3
    } catch (Exception $e) {
        return;
    } finally {
        unlink($p); // RUN:PATH fell_php4
    }
}
two();
""",
    },
    'fell_cs': {
        'Fell.cs': """using System;
using System.IO;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("fell")]
public class FellController : ControllerBase
{
    private const string Root = "/srv/files/";

    [HttpGet("1")]
    public IActionResult One(string p)
    {
        var full = Path.GetFullPath(Path.Combine(Root, p));
        try
        {
            if (!full.StartsWith(Root)) throw new ArgumentException("outside");
        }
        catch (ArgumentException)
        {
            return Content(System.IO.File.ReadAllText(full)); // RUN:PATH fell_cs1
        }
        return Content(System.IO.File.ReadAllText(full)); // NOT:PATH fell_cs2
    }

    [HttpGet("2")]
    public IActionResult Two(string p)
    {
        var full = Path.GetFullPath(Path.Combine(Root, p));
        try
        {
            if (!full.StartsWith(Root)) throw new ArgumentException("outside");
            return Content(System.IO.File.ReadAllText(full)); // NOT:PATH fell_cs3
        }
        catch (ArgumentException)
        {
            return BadRequest();
        }
        finally
        {
            System.IO.File.Delete(full); // RUN:PATH fell_cs4
        }
    }
}
""",
    },
    'fell_rb': {
        'Gemfile': "gem 'sinatra'\n",
        'fell.rb': """require 'sinatra'

ROOT = '/srv/files/'.freeze

get '/1' do
  p = File.expand_path(params[:p], ROOT)
  begin
    raise ArgumentError, 'outside' unless p.start_with?(ROOT)
  rescue ArgumentError
    return File.read(p) # RUN:PATH fell_rb1
  end
  File.read(p) # NOT:PATH fell_rb2
end

get '/2' do
  p = File.expand_path(params[:p], ROOT)
  begin
    raise ArgumentError, 'outside' unless p.start_with?(ROOT)
    File.read(p) # NOT:PATH fell_rb3
  rescue ArgumentError
    halt 400
  ensure
    File.delete(p) # RUN:PATH fell_rb4
  end
end

def show(raw)
  p = File.expand_path(raw, ROOT)
  raise ArgumentError, 'outside' unless p.start_with?(ROOT)
  File.read(p) # NOT:PATH fell_rb5
rescue ArgumentError
  File.read(p) # RUN:PATH fell_rb6
end

get '/3' do
  show(params[:p])
end
""",
    },
    'fell_ts': {
        'package.json': '{"dependencies": {"express": "4"}}\n',
        'fell.ts': """import express from 'express';
import fs from 'fs';
import path from 'path';

const app = express();
const ROOT = '/srv/files/';

function ensureInside(p: string): void {
  if (!p.startsWith(ROOT)) {
    throw new Error('outside');
  }
}

app.get('/1', (req, res) => {
  const p = path.resolve(ROOT, String(req.query.p));
  try {
    ensureInside(p);
  } catch {
    return res.send(fs.readFileSync(p)); // RUN:PATH fell_ts1
  }
  return res.send(fs.readFileSync(p)); // NOT:PATH fell_ts2
});

app.get('/2', async (req, res) => {
  const p = path.resolve(ROOT, String(req.query.p));
  try {
    ensureInside(p);
    await fs.promises.readFile(p); // NOT:PATH fell_ts3
  } catch (e) {
    console.log(e);
  }
  res.send(fs.readFileSync(p)); // RUN:PATH fell_ts4
});

app.get('/3', (req, res) => {
  const p = path.resolve(ROOT, String(req.query.p));
  try { ensureInside(p); res.send(fs.readFileSync(p)); } catch (e) { res.sendStatus(400); } // NOT:PATH fell_ts5
});

app.get('/4', (req, res) => {
  const p = path.resolve(ROOT, String(req.query.p));
  ensureInside(p);
  try {
    res.send(fs.readFileSync(p)); // NOT:PATH fell_ts6
  } catch (e) {
    fs.unlinkSync(p); // NOT:PATH fell_ts7
  } finally {
    fs.accessSync(p); // NOT:PATH fell_ts8
  }
});
app.listen(3000);
""",
    },
    'exts_js': {
        'package.json': '{"dependencies": {"express": "4"}}\n',
        'exts.js': """const express = require('express');
const path = require('path');
const fs = require('fs');
const app = express();
const OK = ['.png', '.jpg'];
const BARE = new Set(['png', 'jpg']);

app.get('/1', (req, res) => {
  const p = req.query.p;
  const { ext } = path.parse(p);
  if (!OK.includes(ext)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH exts_js1
});

app.get('/2', (req, res) => {
  const p = req.query.p;
  const ext = p.split('.').pop().toLowerCase();
  if (!BARE.has(ext)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH exts_js2
});

app.get('/3', (req, res) => {
  const p = req.query.p;
  const ext = path.parse(p).ext;
  if (!OK.includes(ext)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH exts_js3
});

app.get('/4', (req, res) => {
  const p = req.query.p;
  const ext = p.slice(p.lastIndexOf('.')).toLowerCase();
  if (!OK.includes(ext)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH exts_js4
});

app.get('/5', (req, res) => {
  const p = req.query.p;
  const name = path.parse(p).base;
  if (!OK.includes(name)) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH exts_js5
});

app.get('/6', (req, res) => {
  const p = req.query.p;
  if (!OK.includes(path.extname(p))) return res.sendStatus(400);
  res.send(fs.readFileSync(p)); // RUN:PATH exts_js6
});
app.listen(3000);
""",
    },
    'exts_py': {
        'exts.py': """import os
from pathlib import Path, PurePath

from flask import Flask, abort, request

app = Flask(__name__)
OK = {"png", "jpg"}
DOT = {".png", ".jpg"}


def allowed(name):
    return "." in name and name.rsplit(".", 1)[1].lower() in OK


@app.get("/1")
def one():
    p = request.args["p"]
    ext = p.rsplit(".", 1)[1].lower()
    if ext not in OK:
        abort(400)
    return open(p).read() # RUN:PATH exts_py1


@app.get("/2")
def two():
    p = request.args["p"]
    if not allowed(p):
        abort(400)
    return open(p).read() # RUN:PATH exts_py2


@app.get("/3")
def three():
    p = request.args["p"]
    _, ext = os.path.splitext(p)
    if ext not in DOT:
        abort(400)
    return open(p).read() # RUN:PATH exts_py3


@app.get("/4")
def four():
    p = Path(request.args["p"])
    ext = p.suffix.lower()
    if ext not in DOT:
        abort(400)
    return p.read_text() # RUN:PATH exts_py4


@app.get("/5")
def five():
    p = request.args["p"]
    ext = PurePath(p).suffix.lower()
    if ext not in DOT:
        abort(400)
    return open(p).read() # RUN:PATH exts_py5


@app.get("/6")
def six():
    p = request.args["p"]
    last = Path(p).resolve().name
    if last not in ("a.png",):
        abort(400)
    return open(p).read() # RUN:PATH exts_py6
""",
    },
    'exts_php': {
        'one.php': """<?php
$p = $_GET['p'];
$info = pathinfo($p);
if (!in_array(strtolower($info['extension']), ['png', 'jpg'], true)) {
    exit('no');
}
readfile($p); // RUN:PATH exts_php1
""",
        'two.php': """<?php
$p = $_GET['p'];
$parts = explode('.', $p);
$ext = strtolower(end($parts));
if (!in_array($ext, ['png', 'jpg'], true)) {
    exit('no');
}
readfile($p); // RUN:PATH exts_php2
""",
        'three.php': """<?php
$p = $_GET['p'];
$f = new SplFileInfo($p);
if ($f->getExtension() !== 'png') {
    exit('no');
}
readfile($p); // RUN:PATH exts_php3
""",
    },
    'exts_java': {
        'src/main/java/a/Exts.java': """package a;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Exts {
    private static final Set<String> OK = Set.of("png", "jpg");

    @GetMapping("/1")
    public byte[] one(@RequestParam String p) throws Exception {
        String ext = p.substring(p.lastIndexOf('.') + 1).toLowerCase();
        if (!OK.contains(ext)) {
            throw new IllegalArgumentException("no");
        }
        return Files.readAllBytes(Paths.get(p)); // RUN:PATH exts_java1
    }

    @GetMapping("/2")
    public byte[] two(@RequestParam String p) throws Exception {
        String name = Paths.get(p).getFileName().toString();
        if (!OK.contains(name)) {
            throw new IllegalArgumentException("no");
        }
        return Files.readAllBytes(Paths.get(p)); // RUN:PATH exts_java2
    }

    @GetMapping("/3")
    public byte[] three(@RequestParam String p) throws Exception {
        String name = new File(p).getName().toLowerCase();
        if (!OK.contains(name)) {
            throw new IllegalArgumentException("no");
        }
        return Files.readAllBytes(Paths.get(p)); // RUN:PATH exts_java3
    }
}
""",
    },
    'exts_go': {
        'go.mod': "module exts\n\ngo 1.22\n",
        'main.go': """package main

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
)

var ok = map[string]bool{".png": true, ".jpg": true}

func one(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("p")
	ext := path.Ext(p)
	if !ok[ext] {
		http.Error(w, "no", 400)
		return
	}
	b, _ := os.ReadFile(p) // RUN:PATH exts_go1
	w.Write(b)
}

func two(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("p")
	name := filepath.Base(p)
	if name != "a.png" {
		http.Error(w, "no", 400)
		return
	}
	b, _ := os.ReadFile(p) // RUN:PATH exts_go2
	w.Write(b)
}

func main() {
	http.HandleFunc("/1", one)
	http.HandleFunc("/2", two)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    'exts_cs': {
        'Exts.cs': """using System.IO;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("exts")]
public class ExtsController : ControllerBase
{
    private static readonly string[] Ok = { ".png", ".jpg" };

    [HttpGet("1")]
    public IActionResult One(string p)
    {
        var info = new FileInfo(p);
        if (!Ok.Contains(info.Extension.ToLower())) return BadRequest();
        return Content(System.IO.File.ReadAllText(p)); // RUN:PATH exts_cs1
    }

    [HttpGet("2")]
    public IActionResult Two(string p)
    {
        var name = Path.GetFileName(p).ToLower();
        if (!Ok.Contains(name)) return BadRequest();
        return Content(System.IO.File.ReadAllText(p)); // RUN:PATH exts_cs2
    }
}
""",
    },
    'exts_rb': {
        'Gemfile': "gem 'sinatra'\n",
        'exts.rb': """require 'sinatra'

OK = %w[png jpg].freeze

get '/1' do
  p = params[:p]
  ext = p.split('.').last.downcase
  halt 400 unless OK.include?(ext)
  File.read(p) # RUN:PATH exts_rb1
end

get '/2' do
  p = params[:p]
  last = Pathname.new(p).basename.to_s
  halt 400 unless OK.include?(last)
  File.read(p) # RUN:PATH exts_rb2
end
""",
    },
    'allow_py': {
        'up.py': """import os
import re
import subprocess
import uuid

from flask import Flask, abort, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
BOX = "/srv/up"
ALLOWED_EXTENSIONS = {"png", "jpg", "pdf"}


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def is_valid_name(name):
    if not name:
        return False
    ext = os.path.splitext(name)[1]
    return ext in (".png", ".jpg")


def safe_name(name):
    return re.fullmatch(r"[A-Za-z0-9_-]+\\.(png|jpg)", name) is not None


def allowed_image(name):
    if "/" in name or "\\\\" in name or ".." in name:
        return False
    return name.rsplit(".", 1)[-1].lower() in ALLOWED_EXTENSIONS


@app.post("/1")
def one():
    name = request.form["name"]
    if not allowed_file(name):
        abort(400)
    with open(os.path.join(BOX, name), "wb") as out: # RUN:PATH allow_py1
        out.write(request.data)
    return "ok"


@app.post("/2")
def two():
    name = request.form["name"]
    if not allowed_file(name):
        abort(400)
    with open(os.path.join(BOX, secure_filename(name)), "wb") as out: # NOT:PATH allow_py2
        out.write(request.data)
    return "ok"


@app.get("/3")
def three():
    name = request.args["name"]
    if is_valid_name(name):
        return open(os.path.join(BOX, name)).read() # RUN:PATH allow_py3
    return "no", 400


@app.get("/4")
def four():
    name = request.args["name"]
    if not safe_name(name):
        abort(400)
    return open(os.path.join(BOX, name)).read() # NOT:PATH allow_py4


@app.get("/5")
def five():
    name = request.args["name"]
    if not allowed_image(name):
        abort(400)
    return open(os.path.join(BOX, name)).read() # NOT:PATH allow_py5


@app.get("/6")
def six():
    name = request.args["name"]
    if not allowed_file(name):
        abort(400)
    subprocess.run("convert " + name + " out.png", shell=True) # RUN:CMDI allow_py6
    return "ok"


@app.post("/7")
def seven():
    name = request.form["name"]
    if not allowed_file(name):
        abort(400)
    to = os.path.join(BOX, uuid.uuid4().hex + "." + name.rsplit(".", 1)[1].lower())
    with open(to, "wb") as out: # NOT:PATH allow_py7
        out.write(request.data)
    return "ok"
""",
    },
    'allow_js': {
        'package.json': '{"dependencies": {"express": "4"}}\n',
        'up.js': """const express = require('express');
const path = require('path');
const fs = require('fs');
const app = express();
const OK = ['.png', '.jpg'];

function isAllowedFile(name) {
  const ext = path.extname(name).toLowerCase();
  return OK.includes(ext);
}

const isAllowedImage = (name) => /\\.(png|jpe?g)$/i.test(name);

function isSafeName(name) {
  return /^[\\w-]+\\.(png|jpe?g)$/i.test(name);
}

function isAllowedPath(name) {
  if (name.includes('..') || path.isAbsolute(name)) return false;
  return OK.includes(path.extname(name));
}

app.get('/1', (req, res) => {
  const name = req.query.name;
  if (!isAllowedFile(name)) return res.sendStatus(400);
  res.send(fs.readFileSync(path.join('/srv/up', name))); // RUN:PATH allow_js1
});

app.get('/2', (req, res) => {
  const name = req.query.name;
  if (!isAllowedImage(name)) return res.sendStatus(400);
  res.send(fs.readFileSync(path.join('/srv/up', name))); // RUN:PATH allow_js2
});

app.get('/3', (req, res) => {
  const name = req.query.name;
  if (!isSafeName(name)) return res.sendStatus(400);
  res.send(fs.readFileSync(path.join('/srv/up', name))); // NOT:PATH allow_js3
});

app.get('/4', (req, res) => {
  const name = req.query.name;
  if (!isAllowedPath(name)) return res.sendStatus(400);
  res.send(fs.readFileSync(path.join('/srv/up', name))); // NOT:PATH allow_js4
});
app.listen(3000);
""",
    },
    'allow_php': {
        'up.php': """<?php
class Box
{
    private $ok = ['png', 'jpg'];

    private function isAllowed($name)
    {
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        return in_array($ext, $this->ok, true);
    }

    private function isValidName($name)
    {
        return preg_match('/^[a-z0-9_]+\\.(png|jpg)$/D', $name) === 1;
    }

    public function one()
    {
        $name = $_GET['name'];
        if (!$this->isAllowed($name)) {
            exit('no');
        }
        readfile('/srv/up/' . $name); // RUN:PATH allow_php1
    }

    public function two()
    {
        $name = $_GET['name'];
        if (!$this->isValidName($name)) {
            exit('no');
        }
        readfile('/srv/up/' . $name); // NOT:PATH allow_php2
    }
}
$box = new Box();
$box->one();
$box->two();
""",
    },
    'allow_java': {
        'src/main/java/a/Up.java': """package a;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class Up {
    private static final Set<String> OK = Set.of("png", "jpg");

    private boolean isAllowed(String name) {
        if (name == null) {
            return false;
        }
        int i = name.lastIndexOf('.');
        if (i < 0) {
            return false;
        }
        String ext = name.substring(i + 1).toLowerCase();
        return OK.contains(ext);
    }

    private boolean isValid(String name) {
        return !name.contains("..") && !name.contains("/") && OK.contains(name.substring(name.lastIndexOf('.') + 1));
    }

    @PostMapping("/1")
    public void one(@RequestParam MultipartFile file) throws Exception {
        String name = file.getOriginalFilename();
        if (!isAllowed(name)) {
            throw new IllegalArgumentException("no");
        }
        file.transferTo(new File("/srv/up/" + name)); // RUN:PATH allow_java1
    }

    @GetMapping("/2")
    public byte[] two(@RequestParam String name) throws Exception {
        if (!isValid(name)) {
            throw new IllegalArgumentException("no");
        }
        return Files.readAllBytes(Paths.get("/srv/up/" + name)); // NOT:PATH allow_java2
    }

    @GetMapping("/3")
    public byte[] three(@RequestParam String name) throws Exception {
        if (!isAllowed(name)) {
            throw new IllegalArgumentException("no");
        }
        return Files.readAllBytes(Paths.get("/srv/up/" + name)); // RUN:PATH allow_java3
    }
}
""",
    },
    'allow_go': {
        'go.mod': "module up\n\ngo 1.22\n",
        'main.go': """package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

var allowed = map[string]bool{".png": true, ".jpg": true}

func isAllowed(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return allowed[ext]
}

func isValidFile(name string) bool {
	return strings.HasSuffix(name, ".png") || strings.HasSuffix(name, ".jpg")
}

func one(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !isAllowed(name) {
		http.Error(w, "no", 400)
		return
	}
	b, _ := os.ReadFile("/srv/up/" + name) // RUN:PATH allow_go1
	w.Write(b)
}

func two(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !isValidFile(name) {
		http.Error(w, "no", 400)
		return
	}
	b, _ := os.ReadFile("/srv/up/" + name) // RUN:PATH allow_go2
	w.Write(b)
}

func main() {
	http.HandleFunc("/1", one)
	http.HandleFunc("/2", two)
	http.ListenAndServe(":8080", nil)
}
""",
    },
    'allow_cs': {
        'Up.cs': """using System.IO;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("up")]
public class UpController : ControllerBase
{
    private static readonly string[] Ok = { ".png", ".jpg" };

    private bool IsAllowed(string name)
    {
        var ext = Path.GetExtension(name).ToLowerInvariant();
        return Ok.Contains(ext);
    }

    [HttpGet("1")]
    public IActionResult One(string name)
    {
        if (!IsAllowed(name)) return BadRequest();
        return Content(System.IO.File.ReadAllText("/srv/up/" + name)); // RUN:PATH allow_cs1
    }
}
""",
    },
}
