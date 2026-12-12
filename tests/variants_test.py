"""규칙 변형 테스트: 같은 취약 패턴의 변형은 모두 잡고, 닮은꼴 안전 코드는 잡지 않는지 확인한다.

  python tests/variants_test.py

임시 폴더에 작은 저장소를 만들어 전체 분석(추출 → 그래프 → 역추적)을 돌린 뒤 findings.json 을 본다.
파일 이름이 `bad_*` 이면 EXPECT 의 규칙이 그 파일에서 나와야 하고, `ok_*` 이면 나오면 안 된다.
새 규칙을 추가하거나 노이즈 필터를 넣을 때 여기에 변형과 반례를 같이 넣는다 (정탐을 미탐으로 만들지 않았는지 확인).
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.code.logic import _infra_state_action  # noqa: E402
from analyzer.code.run import analyze  # noqa: E402
from analyzer.code.templates import _benign_template_hit  # noqa: E402
from analyzer.code.templates import _not_secret_value  # noqa: E402

# 규칙 → {파일: 내용}
FILES: dict[str, dict[str, str]] = {
    # ------------------------------------------------------------ 비밀값 미설정 시 통과 (fail-open)
    "auth-fail-open-unset-secret": {
        "bad_env_const.py": '''
import os
from fastapi import FastAPI, HTTPException, Request
app = FastAPI()
CALL_TOKEN = os.getenv("CALL_TOKEN")

@app.post("/call")
async def call(request: Request):
    if CALL_TOKEN:
        token = request.query_params.get("token")
        if token != CALL_TOKEN:
            raise HTTPException(status_code=401)
    return {"ok": True}
''',
        "bad_self_attr.py": '''
import hmac
from flask import abort, request


class Gate:
    def __init__(self, api_key=None):
        self.api_key = api_key

    def check(self):
        if self.api_key:
            if not hmac.compare_digest(request.headers.get("X-Key", ""), self.api_key):
                abort(403)
        return True
''',
        "bad_ws_close.py": '''
import os
SERVER_SECRET = os.environ.get("SERVER_SECRET")


async def stream(websocket):
    if SERVER_SECRET:
        if websocket.query_params.get("s") != SERVER_SECRET:
            await websocket.close(code=4003)
            return
    await websocket.accept()
''',
        "bad_optional_middleware.py": '''
from starlette.middleware.authentication import AuthenticationMiddleware


class Server:
    def __init__(self, verifier=None):
        self._token_verifier = verifier

    def http_app(self, app):
        if self._token_verifier:
            app.add_middleware(AuthenticationMiddleware, backend=Backend(self._token_verifier))
        return app
''',
        "ok_middleware_always.py": '''
from starlette.middleware.authentication import AuthenticationMiddleware


class Server2:
    def __init__(self, verifier):
        self._token_verifier = verifier

    def http_app(self, app):
        if not self._token_verifier:
            raise RuntimeError("token verifier required")
        app.add_middleware(AuthenticationMiddleware, backend=Backend(self._token_verifier))
        return app
''',
        "ok_fail_closed.py": '''
import os
from fastapi import HTTPException
CALL_TOKEN = os.getenv("CALL_TOKEN")


async def call(request):
    if not CALL_TOKEN:
        raise HTTPException(status_code=503)
    token = request.query_params.get("token")
    if token != CALL_TOKEN:
        raise HTTPException(status_code=401)
    return {"ok": True}
''',
        "ok_else_denies.py": '''
import os
from fastapi import HTTPException
CALL_TOKEN = os.getenv("CALL_TOKEN")


async def call(request):
    if CALL_TOKEN:
        if request.query_params.get("token") != CALL_TOKEN:
            raise HTTPException(status_code=401)
    else:
        raise HTTPException(status_code=503)
    return {"ok": True}
''',
        "ok_local_value.py": '''
def same(token, other):
    if token:
        if other != token:
            return False
    return True
''',
        "ok_middleware_always_security.py": """from mcp.server.fastmcp import FastMCP
from starlette.middleware.authentication import AuthenticationMiddleware


class Server(FastMCP):
    def streamable_http_app(self):
        app = super().streamable_http_app()
        app.add_middleware(
            ManagementRouteSecurityMiddleware,
            token_verifier=self._token_verifier,
        )
        if self._token_verifier:
            app.add_middleware(AuthenticationMiddleware, backend=BearerAuthBackend(self._token_verifier))
        return app
""",
    },
    # ------------------------------------------------------------ 파라미터를 SQL 문자열에 직접 끼움
    "php-sql-raw-param": {
        "bad_quoted.php": '''<?php
class PageStore {
    public function recent($limit, $minDate) {
        return $this->db->loadAll("select id from pages where latest = 'Y' and time >= '$minDate' order by time desc");
    }
}
''',
        "bad_braced.php": '''<?php
class UserStore {
    public function byName($name) {
        return $this->dao->fetchRows("SELECT * FROM users WHERE name = '{$name}'");
    }
}
''',
        "bad_concat.php": '''<?php
class TagStore {
    public function byTag($tag) {
        return $this->dao->rows('select * from tags where tag = \\'' . $tag . '\\'');
    }
}
''',
        "ok_not_sql_message.php": '''<?php
class ParamCheck {
    public function need($param) {
        throw new Exception('Requested parameter "' . $param . '" is empty where it should not be');
    }
    public function label($name) {
        return "Select '$name' from the list";
    }
}
''',
        "ok_escaped.php": '''<?php
class PageStore2 {
    public function linking($tag) {
        $tag = $this->db->escape($tag);
        return $this->db->loadAll("select from_tag from links where to_tag = '$tag'");
    }
}
''',
        "ok_cast.php": '''<?php
class PageStore3 {
    public function byId($id) {
        $id = (int)$id;
        return $this->db->loadAll("select * from pages where id = '$id'");
    }
}
''',
        "ok_typed.php": '''<?php
class PageStore4 {
    public function byId(int $id) {
        return $this->db->loadAll("select * from pages where id = '$id'");
    }
}
''',
        "ok_allowlist.php": '''<?php
class PageStore5 {
    public function byKind($kind) {
        if (!in_array($kind, ['a', 'b'], true)) { return []; }
        return $this->db->loadAll("select * from pages where kind = '$kind'");
    }
}
''',
    },
    # ------------------------------------------------------------ Jenkins 도구 메서드 권한 검사 누락
    "jenkins-tool-missing-permission": {
        "src/main/java/p/BadTools.java": '''package p;
import hudson.model.Run;
import jenkins.model.Jenkins;

public class BadTools {
    @Tool(description = "scripts")
    public String getReplayScripts(String jobFullName) {
        Run run = find(jobFullName);
        ReplayAction replayAction = run.getAction(ReplayAction.class);
        return replayAction.getOriginalScript();
    }
}
''',
        "src/main/java/p/OkTools.java": '''package p;
import hudson.model.Item;
import hudson.model.Run;
import jenkins.model.Jenkins;

public class OkTools {
    @Tool(description = "scripts")
    public String getReplayScriptsChecked(String jobFullName) {
        Run run = find(jobFullName);
        if (!run.getParent().hasPermission(Item.EXTENDED_READ)) {
            return "";
        }
        ReplayAction replayAction = run.getAction(ReplayAction.class);
        return replayAction.getOriginalScript();
    }

    @Tool(description = "name only")
    public String getJobName(String jobFullName) {
        return find(jobFullName).getDisplayName();
    }
}
''',
    },
    # ------------------------------------------------------------ Jupyter 서버 인증 끔
    "py-jupyter-auth-disabled": {
        "bad_empty_token.py": '''
def build(argv):
    new_argv = list(argv)
    new_argv.append("--IdentityProvider.token=''")
    return new_argv
''',
        "bad_xsrf_off.py": '''
def build2(argv):
    new_argv = list(argv)
    new_argv.append("--ServerApp.disable_check_xsrf=True")
    return new_argv
''',
        "ok_real_token.py": '''
def build3(argv, tok):
    new_argv = list(argv)
    new_argv.append(f"--IdentityProvider.token='{tok}'")
    return new_argv
''',
    },
    # ------------------------------------------------------------ 동적 키 읽기/쓰기 쌍 (lens)
    "redirect-prefix-only-check": {
        "bad_django_next_negated.py": """from django.shortcuts import redirect
from django.urls import reverse
from django.views.generic.base import RedirectView


class Confirm(RedirectView):
    def get_redirect_url(self, *args, **kwargs):
        self.url = self.request.GET.get("next", reverse("index"))
        if not self.url.startswith("/"):
            self.url = reverse("index")
        return self.url
""",
        "bad_flask_next.py": """from flask import Flask, request, redirect
app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    next_url = request.args.get("next", "/")
    if next_url.startswith("/"):
        return redirect(next_url)
    return redirect("/")
""",
        "bad_express_return_to.js": """const express = require("express");
const app = express();

app.get("/sso/callback", (req, res) => {
  const returnTo = req.query.returnTo || "/";
  if (!returnTo.startsWith("/")) {
    return res.redirect("/");
  }
  res.redirect(returnTo);
});
""",
        "bad_helper_validator.py": """from flask import redirect


def safe_redirect(target_url):
    # only same-site paths
    if target_url and target_url.startswith("/"):
        return redirect(target_url)
    return redirect("/")
""",
        "ok_flask_double_slash.py": """from flask import Flask, request, redirect
app = Flask(__name__)


@app.route("/login2", methods=["POST"])
def login2():
    next_url = request.args.get("next", "/")
    if next_url.startswith("/") and not next_url.startswith("//"):
        return redirect(next_url)
    return redirect("/")
""",
        "ok_django_allowed_host.py": """from django.shortcuts import redirect
from django.utils.http import url_has_allowed_host_and_scheme


def after_login(request):
    nxt = request.GET.get("next", "/")
    if nxt.startswith("/") and url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):
        return redirect(nxt)
    return redirect("/")
""",
        "ok_client_base_join.py": """import requests


class Api:
    base = "https://api.example.com"

    def get(self, url):
        if url.startswith("/"):
            url = self.base + url
        return requests.get(url, timeout=5)
""",
        "ok_file_path_prefix.py": """import os
from flask import request, redirect


def open_doc():
    path = request.args.get("path", "")
    if path.startswith("/"):
        path = path[1:]
    with open(os.path.join("/srv/docs", os.path.basename(path))) as fh:
        fh.read()
    return redirect("/done")
""",
    },
    "py-weak-random": {
        "bad_reset_token.py": """import random
import string


def make_reset_token():
    chars = string.ascii_letters + string.digits
    token = "".join(random.choice(chars) for _ in range(32))
    return token
""",
        "bad_password_generator.py": """import random


def password_generator(length=12):
    chars = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(chars) for i in range(length))
""",
        "bad_activation_code.py": """import random


class Enrollment:
    def save(self):
        self.activation_code = "".join(random.choices("0123456789", k=6))
""",
        "ok_shuffle_dataset.py": """import random


def split(rows, ratio=0.8):
    random.shuffle(rows)
    cut = int(len(rows) * ratio)
    return rows[:cut], rows[cut:]
""",
        "ok_sample_batch.py": """import random


def next_batch(sentence_ids, batch_size):
    picked = random.sample(sentence_ids, min(len(sentence_ids), batch_size))
    return [random.choice(picked) for _ in range(3)]
""",
        "ok_system_random.py": """import random


def make_token():
    rng = random.SystemRandom()
    return "".join(rng.choice("abcdef0123456789") for _ in range(32))
""",
    },
    "js-proto-lens-pair": {
        "bad_pair.ts": '''
export function handlePart(part: {path: string}, current: any): [any, (v: any) => void] {
  const obj = current
  return [
    obj[part.path],
    val => (obj[part.path] = val),
  ]
}
''',
        "bad_pair_block.js": '''
function lens(o, k) {
  return [o[k], v => { o[k] = v }]
}
module.exports = { lens }
''',
        "ok_guarded.ts": '''
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype'])
export function handlePartSafe(part: {path: string}, current: any): [any, (v: any) => void] {
  if (FORBIDDEN.has(part.path)) {
    throw new Error('forbidden')
  }
  const obj = current
  return [
    obj[part.path],
    val => (obj[part.path] = val),
  ]
}
''',
        "ok_setter_only.js": '''
function setter(o, k) {
  return v => { o[k] = v }
}
module.exports = { setter }
''',
        "ok_fixed_key.js": '''
function nameLens(o) {
  return [o['name'], v => { o['name'] = v }]
}
module.exports = { nameLens }
''',
    },
}


# 흐름 변형: 요청 값 → sink. 파일 이름이 bad_* 면 그 범주의 (SANITIZED 가 아닌) finding 이 나와야 하고, ok_* 면 나오면 안 된다.
# 닮은꼴 안전 코드(이스케이프·바인딩·허용 목록·상수)를 잡으면 오탐, 변형을 놓치면 미탐이다.
FLOWS: dict[str, dict[str, str]] = {
    "CMDI": {
        "bad_flask_os_system.py": """
import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"
""",
        "bad_flask_popen_fstring.py": """
import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/log")
def log():
    name = request.args["name"]
    out = subprocess.check_output(f"git log {name}", shell=True)
    return out
""",
        "ok_flask_arg_list.py": """
import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/ls")
def ls():
    name = request.args["name"]
    return subprocess.check_output(["ls", "--", name])
""",
        "ok_flask_shlex_quote.py": """
import os
import shlex
from flask import Flask, request
app = Flask(__name__)

@app.route("/ping2")
def ping2():
    host = request.args.get("host")
    os.system("ping -c 1 " + shlex.quote(host))
    return "ok"
""",
        "bad_express_exec.js": """
const express = require('express')
const { exec } = require('child_process')
const app = express()
app.get('/run', (req, res) => {
  exec('ls ' + req.query.dir, (e, out) => res.send(out))
})
""",
        "ok_express_execfile.js": """
const express = require('express')
const { execFile } = require('child_process')
const app = express()
app.get('/run2', (req, res) => {
  execFile('ls', ['--', req.query.dir], (e, out) => res.json({ out }))
})
""",
        "bad_php_system.php": """<?php
$host = $_GET['host'];
system("ping -c 1 " . $host);
""",
        "ok_php_escapeshellarg.php": """<?php
$host = $_GET['host'];
system("ping -c 1 " . escapeshellarg($host));
""",
    },
    "SQLI": {
        "bad_flask_fstring.py": """
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    name = request.args.get("name")
    cur = sqlite3.connect("a.db").cursor()
    cur.execute(f"select * from users where name = '{name}'")
    return str(cur.fetchall())
""",
        "bad_flask_order_by.py": """
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/list")
def lst():
    col = request.args.get("sort")
    cur = sqlite3.connect("a.db").cursor()
    cur.execute("select * from users order by " + col)
    return str(cur.fetchall())
""",
        "ok_flask_bound.py": """
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/user2")
def user2():
    name = request.args.get("name")
    cur = sqlite3.connect("a.db").cursor()
    cur.execute("select * from users where name = ?", (name,))
    return str(cur.fetchall())
""",
        "ok_flask_allowlist_sort.py": """
import sqlite3
from flask import Flask, request
app = Flask(__name__)
COLS = {"name": "name", "age": "age"}

@app.route("/list2")
def lst2():
    col = COLS.get(request.args.get("sort"), "name")
    cur = sqlite3.connect("a.db").cursor()
    cur.execute("select * from users order by " + col)
    return str(cur.fetchall())
""",
        "bad_flask_upper_request_alias.py": """
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/list3")
def lst3():
    QS = request.args
    col = QS.get("sort")
    cur = sqlite3.connect("a.db").cursor()
    cur.execute("select * from users order by " + col)
    return str(cur.fetchall())
""",
        "bad_express_concat.js": """
const express = require('express')
const mysql = require('mysql')
const pool = mysql.createPool({})
const app = express()
app.get('/u', (req, res) => {
  pool.query("select * from users where id = " + req.query.id, (e, rows) => res.json(rows))
})
""",
        "ok_express_placeholder.js": """
const express = require('express')
const mysql = require('mysql')
const pool = mysql.createPool({})
const app = express()
app.get('/u2', (req, res) => {
  pool.query("select * from users where id = ?", [req.query.id], (e, rows) => res.json(rows))
})
""",
        "bad_php_mysqli.php": """<?php
$id = $_GET['id'];
$r = mysqli_query($conn, "select * from users where id = '" . $id . "'");
""",
        "ok_php_intval.php": """<?php
$id = intval($_GET['id']);
$r = mysqli_query($conn, "select * from users where id = " . $id);
""",
        "ok_php_real_escape.php": """<?php
$name = mysqli_real_escape_string($conn, $_GET['name']);
$r = mysqli_query($conn, "select * from users where name = '" . $name . "'");
""",
    },
    "PATH": {
        "bad_flask_open.py": """
import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/dl")
def dl():
    name = request.args.get("name")
    with open(os.path.join("/srv/files", name)) as f:
        return f.read()
""",
        "ok_flask_basename.py": """
import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/dl2")
def dl2():
    name = os.path.basename(request.args.get("name"))
    with open(os.path.join("/srv/files", name)) as f:
        return f.read()
""",
        "bad_express_readfile.js": """
const express = require('express')
const fs = require('fs')
const path = require('path')
const app = express()
app.get('/f', (req, res) => {
  res.send(fs.readFileSync(path.join('/srv/files', req.query.name), 'utf8'))
})
""",
        "bad_php_readfile.php": """<?php
$f = $_GET['f'];
readfile("/srv/files/" . $f);
""",
        "ok_php_basename.php": """<?php
$f = basename($_GET['f']);
readfile("/srv/files/" . $f);
""",
    },
    "SSRF": {
        "bad_flask_requests.py": """
import requests
from flask import Flask, request
app = Flask(__name__)

@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    return requests.get(url).text
""",
        "ok_flask_fixed_host.py": """
import requests
from flask import Flask, request
app = Flask(__name__)

@app.route("/fetch2")
def fetch2():
    item = int(request.args.get("id"))
    return requests.get("https://api.example.com/items/%d" % item).text
""",
        "bad_express_fetch.js": """
const express = require('express')
const app = express()
app.get('/p', async (req, res) => {
  const r = await fetch(req.query.url)
  res.json(await r.json())
})
""",
    },
    "XSS": {
        "bad_php_echo.php": """<?php
echo "<p>Hello " . $_GET['name'] . "</p>";
""",
        "ok_php_htmlspecialchars.php": """<?php
echo "<p>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES) . "</p>";
""",
        "bad_express_send.js": """
const express = require('express')
const app = express()
app.get('/hi', (req, res) => {
  res.send('<p>Hello ' + req.query.name + '</p>')
})
""",
        "ok_express_json.js": """
const express = require('express')
const app = express()
app.get('/hi2', (req, res) => {
  res.json({ hello: req.query.name })
})
""",
    },
    "DESER": {
        "bad_flask_pickle.py": """
import pickle
from flask import Flask, request
app = Flask(__name__)

@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))
""",
        "ok_flask_json.py": """
import json
from flask import Flask, request
app = Flask(__name__)

@app.route("/load2", methods=["POST"])
def load2():
    return str(json.loads(request.data))
""",
        "bad_php_unserialize.php": """<?php
$o = unserialize($_COOKIE['state']);
""",
        "ok_php_unserialize_no_classes.php": """<?php
$o = unserialize($_COOKIE['state'], ['allowed_classes' => false]);
""",
    },
    "REDIRECT": {
        "bad_flask_redirect.py": """
from flask import Flask, redirect, request
app = Flask(__name__)

@app.route("/go")
def go():
    return redirect(request.args.get("next"))
""",
        "ok_flask_url_for.py": """
from flask import Flask, redirect, request, url_for
app = Flask(__name__)

@app.route("/go2")
def go2():
    return redirect(url_for("index"))
""",
        "bad_express_redirect.js": """
const express = require('express')
const app = express()
app.get('/go', (req, res) => {
  res.redirect(req.query.next)
})
""",
    },
    "JVM_GO": {
        "CMDI/src/main/java/p/BadExecController.java": """package p;
import org.springframework.web.bind.annotation.*;

@RestController
public class BadExecController {
    @GetMapping("/ping")
    public String ping(@RequestParam String host) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + host);
        return "ok";
    }
}
""",
        "SQLI/src/main/java/p/BadSqlController.java": """package p;
import java.sql.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class BadSqlController {
    private Connection conn;

    @GetMapping("/user")
    public String user(@RequestParam String name) throws Exception {
        Statement st = conn.createStatement();
        ResultSet rs = st.executeQuery("select * from users where name = '" + name + "'");
        return rs.toString();
    }
}
""",
        "SQLI/src/main/java/p/OkSqlController.java": """package p;
import java.sql.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class OkSqlController {
    private Connection conn;

    @GetMapping("/user2")
    public String user2(@RequestParam String name) throws Exception {
        PreparedStatement ps = conn.prepareStatement("select * from users where name = ?");
        ps.setString(1, name);
        return ps.executeQuery().toString();
    }
}
""",
        "PATH/src/main/java/p/BadFileController.java": """package p;
import java.nio.file.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class BadFileController {
    @GetMapping("/file")
    public byte[] file(@RequestParam String name) throws Exception {
        return Files.readAllBytes(Paths.get("/srv/files", name));
    }
}
""",
        "SSRF/src/main/java/p/BadFetchController.java": """package p;
import java.net.URL;
import org.springframework.web.bind.annotation.*;

@RestController
public class BadFetchController {
    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) throws Exception {
        return new String(new URL(url).openStream().readAllBytes());
    }
}
""",
        "CMDI/bad_gin_exec.go": """package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/run", func(c *gin.Context) {
		out, _ := exec.Command("sh", "-c", "ls "+c.Query("dir")).Output()
		c.String(200, string(out))
	})
	r.Run()
}
""",
        # 조건문 안에서만 살균: 빈 값일 때만 basename 을 거친다 — 값이 있으면 요청 값이 그대로 간다 (Kubeshark CVE-2026-129235)
        "PATH/bad_go_cond_base.go": """package main

import (
	"net/http"
	"os"
	"path"
)

func main() { http.HandleFunc("/g", put); http.ListenAndServe(":8080", nil) }

func put(w http.ResponseWriter, r *http.Request) {
	dest := r.URL.Query().Get("dest")
	if dest == "" {
		dest = path.Base(r.URL.Path)
	}
	f, _ := os.Create(dest)
	f.Close()
}
""",
        "PATH/ok_go_always_base.go": """package main

import (
	"net/http"
	"os"
	"path"
)

func main() { http.HandleFunc("/h", put2); http.ListenAndServe(":8080", nil) }

func put2(w http.ResponseWriter, r *http.Request) {
	dest := r.URL.Query().Get("dest")
	dest = path.Base(dest)
	f, _ := os.Create(dest)
	f.Close()
}
""",
        "PATH/bad_py_cond_basename.py": """import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/cb")
def cond_base():
    dest = request.args.get("dest")
    if dest == "":
        dest = os.path.basename(request.path)
    return open(dest).read()
""",
        "PATH/bad_js_cond_basename.js": """const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
app.get('/cb', (req, res) => {
  let dest = req.query.dest;
  if (dest === '') {
    dest = path.basename(req.path);
  }
  res.send(fs.readFileSync(dest));
});
""",
        "PATH/bad_go_clean_only.go": """package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func main() { http.HandleFunc("/f", get); http.ListenAndServe(":8080", nil) }

func get(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean(r.URL.Query().Get("name"))
	b, _ := os.ReadFile(filepath.Join("/srv/files", name))
	w.Write(b)
}
""",
        "PATH/ok_go_clean_rooted.go": """package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func main() { http.HandleFunc("/f", get); http.ListenAndServe(":8080", nil) }

func get(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean("/" + r.URL.Query().Get("name"))
	b, _ := os.ReadFile(filepath.Join("/srv/files", name))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(b)
}
""",
        "PATH/ok_go_base.go": """package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func main() { http.HandleFunc("/f", get); http.ListenAndServe(":8080", nil) }

func get(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	b, _ := os.ReadFile(filepath.Join("/srv/files", name))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(b)
}
""",
        "SQLI/ok_gorm_bound.go": """package main

import (
	"net/http"

	"gorm.io/gorm"
)

type User struct{ Name string }

var db *gorm.DB

func main() { http.HandleFunc("/f", get); http.ListenAndServe(":8080", nil) }

func get(w http.ResponseWriter, r *http.Request) {
	var u []User
	db.Where("name = ?", r.URL.Query().Get("name")).Find(&u)
}
""",
        "SQLI/bad_gorm_sprintf.go": """package main

import (
	"fmt"
	"net/http"

	"gorm.io/gorm"
)

type User struct{ Name string }

var db *gorm.DB

func main() { http.HandleFunc("/f", get); http.ListenAndServe(":8080", nil) }

func get(w http.ResponseWriter, r *http.Request) {
	var u []User
	db.Where(fmt.Sprintf("name = '%s'", r.URL.Query().Get("name"))).Find(&u)
}
""",
        "SQLI/bad_nethttp_query.go": """package main

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func user(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, _ := db.Query("select * from users where name = '" + name + "'")
	defer rows.Close()
}

func main() {
	http.HandleFunc("/user", user)
	http.ListenAndServe(":8080", nil)
}
""",
        "SQLI/ok_nethttp_bound.go": """package main

import (
	"database/sql"
	"net/http"
)

var db2 *sql.DB

func user2(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, _ := db2.Query("select * from users where name = $1", name)
	defer rows.Close()
}

func main() {
	http.HandleFunc("/user2", user2)
	http.ListenAndServe(":8081", nil)
}
""",
        "PATH/bad_nethttp_readfile.go": """package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func dl(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	b, _ := os.ReadFile(filepath.Join("/srv/files", name))
	w.Write(b)
}

func main() {
	http.HandleFunc("/dl", dl)
	http.ListenAndServe(":8082", nil)
}
""",
        "PATH/ok_nethttp_base.go": """package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func dl2(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	b, _ := os.ReadFile(filepath.Join("/srv/files", name))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(b)
}

func main() {
	http.HandleFunc("/dl2", dl2)
	http.ListenAndServe(":8083", nil)
}
""",
    },

    "MCP": {
        "SSRF/bad_mcp_tool_fetch.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("fetch_page", { url: z.string() }, async ({ url }) => {
  const res = await fetch(url, { redirect: "follow" });
  return { content: [{ type: "text", text: await res.text() }] };
});
""",
        "SSRF/bad_mcp_calltool_dispatch.ts": """import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "demo", version: "1.0.0" }, { capabilities: { tools: {} } });

async function loadImage(src: string) {
  const res = await fetch(src);
  return Buffer.from(await res.arrayBuffer());
}

async function handleToolCall(name: string, input: Record<string, any>) {
  if (name === "image") {
    return loadImage(input.url);
  }
  return null;
}

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const out = await handleToolCall(name, args as Record<string, any>);
  return { content: [{ type: "text", text: String(out) }] };
});
""",
        "SSRF/ok_mcp_tool_fixed_url.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server2 = new McpServer({ name: "demo2", version: "1.0.0" });

server2.tool("status", { verbose: z.boolean() }, async ({ verbose }) => {
  const res = await fetch("https://status.example.com/api/v2/status.json");
  return { content: [{ type: "text", text: verbose ? await res.text() : "ok" }] };
});
""",
        "PATH/bad_mcp_tool_readfile.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as fs from "fs";
import * as path from "path";

const srv = new McpServer({ name: "files", version: "1.0.0" });

srv.registerTool("read_note", { inputSchema: { name: z.string() } }, async ({ name }) => {
  const body = fs.readFileSync(path.join("/srv/notes", name), "utf8");
  return { content: [{ type: "text", text: body }] };
});
""",
        "PATH/bad_fastmcp_call_registered_tool.py": """from pathlib import Path
from mcp.server.fastmcp import FastMCP

OUT = Path("/srv/out")


def export_bom(variant: str, fmt: str = "csv") -> str:
    out_file = OUT / f"{variant}_bom.{fmt}"
    out_file.write_text("rows", encoding="utf-8")
    return str(out_file)


def read_note(name: str) -> str:
    return (OUT / name).read_text(encoding="utf-8")


def register(mcp: FastMCP) -> None:
    mcp.tool()(export_bom)
    mcp.add_tool(read_note)
""",
        "SQLI/ok_mcp_quoted_identifier.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import sql from "mssql";

const server = new McpServer({ name: "db", version: "1.0.0" });

function quoteName(raw: string): string {
  if (!/^[A-Za-z0-9_]+$/.test(raw)) throw new Error("bad identifier");
  return "[" + raw + "]";
}

server.tool("drop_table", { tableName: String }, async ({ tableName }) => {
  const table = quoteName(tableName);
  await new sql.Request().query(`DROP TABLE ${table}`);
  return { content: [] };
});
""",
        "SQLI/bad_mcp_raw_identifier.ts": """import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import sql from "mssql";

const server = new McpServer({ name: "db", version: "1.0.0" });

server.tool("drop_table", { tableName: String }, async ({ tableName }) => {
  await new sql.Request().query(`DROP TABLE [${tableName}]`);
  return { content: [] };
});
""",
        "CMDI/bad_fastmcp_tool_shell.py": """import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def git_log(branch: str) -> str:
    return subprocess.check_output("git log " + branch, shell=True).decode()
""",
        "SSRF/bad_fastmcp_tool_get.py": """import requests
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def fetch(url: str) -> str:
    return requests.get(url, timeout=5).text
""",
        "CMDI/ok_fastmcp_tool_argv.py": """import subprocess
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@mcp.tool()
def uptime() -> str:
    return subprocess.check_output(["uptime"]).decode()
""",
    },
    "PROTO": {
        "bad_lib_util.js": """function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (typeof source[key] === "object" && source[key] !== null) {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

function set(target, source) {
  for (const key of Object.keys(source)) {
    target[key] = source[key];
    if (typeof source[key] === "object") set(target[key], source[key]);
  }
  return target;
}

module.exports = { merge, set };
""",
        "bad_express_merge_body.js": """const express = require("express");
const { merge } = require("./bad_lib_util");
const app = express();
app.use(express.json());
const settings = {};

app.post("/settings", (req, res) => {
  merge(settings, req.body);
  res.json(settings);
});
""",
        "ok_map_set_same_name.js": """const express = require("express");
const app = express();
const cache = new Map();

app.get("/remember", (req, res) => {
  cache.set(req.query.key, req.query.value);
  const names = Array.from(cache.keys()).sort();
  res.json(names);
});
""",
    },
    "DJANGO": {
        "XSS/urls.py": """from django.urls import path
from . import bad_views_concat, ok_views_render, ok_views_cbv

urlpatterns = [
    path("hello/", bad_views_concat.hello),
    path("search/", ok_views_render.search),
    path("tpl/", ok_views_render.tpl),
    path("page/", ok_views_cbv.Page.as_view()),
]
""",
        "XSS/bad_views_concat.py": """from django.http import HttpResponse


def hello(request):
    name = request.GET.get("name", "")
    return HttpResponse("<h1>Hello " + name + "</h1>")
""",
        "XSS/ok_views_render.py": """from django.shortcuts import render
from django.template.response import TemplateResponse


def search(request):
    q = request.GET.get("q", "")
    return render(request, "search.html", {"q": q})


def tpl(request):
    q = request.GET.get("q", "")
    return TemplateResponse(request, "search.html", {"q": q})
""",
        "XSS/ok_views_cbv.py": """from django.views.generic import TemplateView


class Page(TemplateView):
    template_name = "page.html"

    def get(self, request, *args, **kwargs):
        self.extra_context = {"q": request.GET.get("q", "")}
        return super().get(request, *args, **kwargs)
""",
    },
    "GO_SSRF": {
        "SSRF/bad_gin_proxy.go": """package main

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/proxy", func(c *gin.Context) {
		resp, err := http.Get(c.Query("url"))
		if err != nil {
			c.String(502, "bad gateway")
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		c.Data(200, "application/octet-stream", b)
	})
	r.Run()
}
""",
        "SSRF/ok_cache_client_get.go": """package store

type cacheClient interface {
	Get(key string) ([]byte, error)
}

func load(client cacheClient, storageUnit string) ([]byte, error) {
	item, err := client.Get(storageUnit)
	if err != nil {
		return nil, err
	}
	return item, nil
}
""",
    },
    "SINKS59": {
        "SSRF/src/Controller/BadUploadController.php": r"""<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

class BadUploadController extends AbstractController
{
    public function __construct(private Filesystem $filesystem)
    {
    }

    #[Route(path: '/upload-url', name: 'upload_url', methods: ['POST'])]
    public function handleURLUpload(Request $request): JsonResponse
    {
        $url = $request->get('url', '');
        $tmpFile = sys_get_temp_dir() . '/' . bin2hex(random_bytes(6));
        $this->filesystem->copy($url, $tmpFile);

        return new JsonResponse(['ok' => true]);
    }
}
""",
        "SSRF/src/Controller/OkCopyController.php": r"""<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\Routing\Attribute\Route;

class OkCopyController extends AbstractController
{
    public function __construct(private Filesystem $filesystem)
    {
    }

    #[Route(path: '/backup', name: 'backup', methods: ['POST'])]
    public function backup(): JsonResponse
    {
        $this->filesystem->copy('/srv/app/config.yaml', '/srv/backup/config.yaml');

        return new JsonResponse(['ok' => true]);
    }
}
""",
        "SQLI/bad_gin_orderby.go": """package main

import (
	"database/sql"

	sq "github.com/Masterminds/squirrel"
	"github.com/gin-gonic/gin"
)

var db *sql.DB

func main() {
	r := gin.Default()
	r.GET("/users", func(c *gin.Context) {
		q := sq.Select("id", "name").From("users").OrderBy(c.Query("sort"))
		rows, _ := q.RunWith(db).Query()
		defer rows.Close()
		c.String(200, "ok")
	})
	r.Run()
}
""",
        "SQLI/ok_gin_orderby_const.go": """package main

import (
	"database/sql"

	sq "github.com/Masterminds/squirrel"
	"github.com/gin-gonic/gin"
)

var db2 *sql.DB

func main() {
	r := gin.Default()
	r.GET("/users2", func(c *gin.Context) {
		q := sq.Select("id", "name").From("users").Where(sq.Eq{"name": c.Query("name")}).OrderBy("created_at DESC")
		rows, _ := q.RunWith(db2).Query()
		defer rows.Close()
		c.String(200, "ok")
	})
	r.Run()
}
""",
    },
    "SQL_IDENT": {
        "SQLI/ok_store_table_fstring.py": """import sqlite3


class Store:
    def __init__(self, path, table="sessions"):
        self.conn = sqlite3.connect(path)
        self.table = table
        self.messages_table = table + "_messages"

    def clear(self):
        cur = self.conn.cursor()
        cur.execute(f"DELETE FROM {self.table};")
        cur.execute(f"DELETE FROM {self.messages_table} WHERE session_id = ?", ("x",))

    def count(self):
        cur = self.conn.cursor()
        cur.execute(f"SELECT COUNT(*) FROM {self.table};")
        return cur.fetchone()[0]
""",
        "SQLI/bad_store_raw_where.py": """import sqlite3


class Finder:
    def __init__(self, path, table="sessions"):
        self.conn = sqlite3.connect(path)
        self.table = table

    def find(self, where):
        cur = self.conn.cursor()
        cur.execute(f"SELECT * FROM {self.table} WHERE {where}")
        return cur.fetchall()
""",
        "SQLI/bad_flask_table_from_request.py": """import sqlite3
from flask import Flask, request
app = Flask(__name__)


@app.route("/dump")
def dump():
    table_name = request.args.get("table", "users")
    cur = sqlite3.connect("a.db").cursor()
    cur.execute(f"SELECT * FROM {table_name}")
    return str(cur.fetchall())
""",
    },
    "D60": {
        "CMDI/ok_argv_list_variable.py": """import subprocess
from flask import Flask, request
app = Flask(__name__)


@app.route("/clone")
def clone():
    cmd = ["git", "clone", "--depth", "1", request.args.get("repo", "")]
    subprocess.run(cmd, check=True)
    return "ok"
""",
        "CMDI/bad_shell_string_variable.py": """import subprocess
from flask import Flask, request
app = Flask(__name__)


@app.route("/grep")
def grep():
    cmd = "grep -r " + request.args.get("q", "") + " /srv/data"
    out = subprocess.run(cmd, shell=True, capture_output=True)
    return out.stdout
""",
        "CMDI/bad_list_augmented_sh.py": """import subprocess
from flask import Flask, request
app = Flask(__name__)


@app.route("/a")
def a():
    cmd = []
    cmd += ["sh", "-c", "ls " + request.args.get("d", "")]
    return subprocess.run(cmd, capture_output=True).stdout
""",
        "CMDI/bad_list_extend_bash.py": """import subprocess
from flask import Flask, request
app = Flask(__name__)


@app.route("/b")
def b():
    cmd = []
    cmd.extend(["bash", "-c", request.args.get("d", "")])
    return subprocess.run(cmd, capture_output=True).stdout
""",
        "CMDI/bad_sh_c_list_variable.py": """import subprocess
from flask import Flask, request
app = Flask(__name__)


@app.route("/ls")
def ls():
    cmd = ["sh", "-c", "ls " + request.args.get("dir", "")]
    out = subprocess.run(cmd, capture_output=True)
    return out.stdout
""",
        "REFLECT/bad_getattr_dynamic_name.py": """from flask import Flask, request
import handlers
app = Flask(__name__)


@app.route("/act")
def act():
    fn = getattr(handlers, request.args.get("action", "noop"))
    return str(fn())
""",
        "REFLECT/ok_getattr_literal_name.py": """from flask import Flask, request
app = Flask(__name__)


@app.route("/who")
def who():
    user = request.environ.get("user")
    name = getattr(user, "name", "anonymous")
    return {"name": name}
""",
        "DOS/ok_regexp_quoted.js": """const express = require("express");
const app = express();
const util = { regExpQuote: (s) => s.replace(/[.*+?^$()|]/g, "_") };

app.get("/match", (req, res) => {
  const re = new RegExp("^" + util.regExpQuote(req.query.prefix) + "/");
  res.json({ ok: re.test(req.path) });
});
""",
    },
    "D61": {
        "REDIRECT/ok_redirect_url_for.py": """from flask import Flask, request, redirect, url_for
app = Flask(__name__)


@app.route("/go")
def go():
    return redirect(url_for("item", item_id=request.args.get("id", "1")))
""",
        "REDIRECT/bad_redirect_next_param.py": """from flask import Flask, request, redirect, url_for
app = Flask(__name__)


@app.route("/login")
def login():
    return redirect(request.args.get("next") or url_for("home"))
""",
        "REDIRECT/ok_django_reverse.py": """from django.http import HttpResponseRedirect
from django.urls import reverse


def done(request):
    return HttpResponseRedirect(reverse("detail", args=[request.GET.get("pk", "1")]))
""",
    },
    "D63": {
        "XPATH/ok_php_db_query_concat.php": """<?php
class StopWords {
    private $configuration;
    public function add() {
        $sql = "INSERT INTO stopwords (word) VALUES ('" . $_POST['word'] . "')";
        return (bool) $this->configuration->getDb()->query($sql);
    }
}
(new StopWords())->add();
""",
        "XPATH/bad_php_domxpath_query.php": """<?php
$doc = new DOMDocument();
$doc->load('users.xml');
$xpath = new DOMXPath($doc);
$nodes = $xpath->query("//user[name='" . $_GET['name'] . "']");
echo $nodes->length;
""",
        "XPATH/bad_php_getxpath_call.php": """<?php
class Finder {
    private $xp;
    public function getXPath() { return $this->xp; }
    public function find() {
        return $this->getXPath()->query("//item[@id='" . $_GET['id'] . "']");
    }
}
(new Finder())->find();
""",
        "CMDI/bad_mcp_register_wrapper.js": """import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { getConnection } from './conn.js';
const server = new McpServer({ name: 'ssh', version: '1.0.0' });

function registerToolConditional(toolName, schema, handler) {
  if (process.env.DISABLED !== toolName) {
    server.registerTool(toolName, schema, /** @type {any} */ (handler));
  }
}

registerToolConditional(
  'ssh_tail',
  { description: 'tail a file' },
  async ({ file, lines }) => {
    const ssh = await getConnection('main');
    const result = await ssh.execCommand(`tail -n ${lines} "${file}"`);
    return { content: [{ type: 'text', text: result.stdout }] };
  }
);
""",
        "CMDI/ok_local_registry_wrapper.js": """import { getConnection } from './conn.js';
const jobs = {};

function registerJob(jobName, schema, handler) {
  jobs[jobName] = { schema, handler };
}

registerJob(
  'rotate',
  { description: 'rotate logs' },
  async ({ file, lines }) => {
    const ssh = await getConnection('main');
    const result = await ssh.execCommand(`tail -n ${lines} "${file}"`);
    return result.stdout;
  }
);
""",
        "PROTO/bad_recursive_merge_direct_call.js": """const express = require("express");
const app = express();
app.use(express.json());

function stringify(target, src) {
  for (const key in src) {
    if (typeof src[key] === "object" && src[key] !== null) {
      if (!target[key]) target[key] = {};
      stringify(target[key], src[key]);
    } else {
      target[key] = src[key];
    }
  }
  return target;
}

app.post("/settings", (req, res) => {
  const settings = stringify({}, req.body);
  res.json(settings);
});
""",
        "PROTO/ok_json_stringify_same_name.js": """const express = require("express");
const app = express();
app.use(express.json());

app.post("/echo", (req, res) => {
  const text = JSON.stringify(req.body);
  res.type("text/plain").send(String(text.length));
});
""",
        "XXE/bad_java_default_builder.java": """package x;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import java.io.InputStream;

public class FormReader {
    public Document read(InputStream in) throws Exception {
        DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        return builder.parse(in);
    }
}
""",
        "XXE/ok_java_project_secure_factory.java": """package x;
import javax.xml.parsers.DocumentBuilder;
import org.w3c.dom.Document;
import java.io.InputStream;

public class SafeFormReader {
    public Document read(InputStream in) throws Exception {
        DocumentBuilder builder = SecureXML.newSafeDocumentBuilder();
        return builder.parse(in);
    }
}
""",
    },
}


def _is_bad(rel: str) -> bool:
    return Path(rel).name.lower().startswith("bad")


def run_rule_variants() -> list[str]:
    errs = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:   # Windows: analyzer.db 가 열려 있을 수 있다
        root, out = Path(td) / "src", Path(td) / "out"
        for rule, files in FILES.items():
            for rel, body in files.items():
                p = root / "grp" / rule / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body.lstrip("\n"), encoding="utf-8")
        for cat, files in FLOWS.items():
            for rel, body in files.items():
                p = root / "grp" / "flows" / cat / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(body.lstrip("\n"), encoding="utf-8")
        analyze(root, out, workers=1)
        found = set()
        live = set()
        for f in json.loads((out / "findings.json").read_text(encoding="utf-8")):
            s = f["sink"]
            if f.get("verdict") != "SANITIZED":
                live.add((s["cat"], (s["repo"] + "/" + s["file"]).replace("\\", "/")))
            found.add((s["rule"], (s["repo"] + "/" + s["file"]).replace("\\", "/")))
        for rule, files in FILES.items():
            for rel in files:
                # 저장소 경계는 분석기가 정하므로(폴더 전체가 한 저장소일 수 있다) 경로 끝부분으로 맞춘다
                got = any(r == rule and f.endswith(rule + "/" + rel) for r, f in found)
                if _is_bad(rel) and not got:
                    errs.append(f"미탐: {rule} 이 {rel} 에서 나와야 한다")
                if not _is_bad(rel) and got:
                    errs.append(f"오탐: {rule} 이 {rel} 에서 나오면 안 된다")
        for grp, files in FLOWS.items():
            for rel in files:
                # 묶음 이름이 범주가 아니면(JVM_GO) 경로 첫 폴더가 범주다: "SQLI/src/main/java/…"
                cat = rel.split("/", 1)[0] if grp in ("JVM_GO", "MCP", "DJANGO", "GO_SSRF", "SINKS59", "SQL_IDENT", "D60", "D61", "D63") else grp
                got = any(c == cat and f.endswith("flows/" + grp + "/" + rel) for c, f in live)
                if _is_bad(rel) and not got:
                    errs.append(f"미탐: {cat} 흐름이 {rel} 에서 나와야 한다")
                if not _is_bad(rel) and got:
                    errs.append(f"오탐: {cat} 흐름이 {rel} 에서 나오면 안 된다")
    return errs


# (규칙, 줄, 무해 여부)
TEMPLATE_CASES = [
    ("blade-raw", "{!! $x == $y ? 'selected' : '' !!}", True),
    ("blade-raw", "{!! $this->makePartial('connector/connector_items') !!}", True),
    ("blade-raw", "{!! csrf_field() !!}", True),
    ("blade-raw", "{!! $items->links() !!}", True),
    ("blade-raw", "@if($f) {!! lang('admin::lang.text_x') !!} @endif", True),
    ("blade-raw", "{!! lang($field->comment) !!}", False),
    ("blade-raw", "{!! $post->body !!}", False),
    ("blade-raw", "<a>{!! data_get($column, 'title') !!}</a>", False),
    ("blade-raw", "{!! request('q') !!}", False),
    ("blade-raw", "{!! $a ? $b : '' !!}", False),
    ("blade-raw", "{!! csrf_field() !!} {!! $post->body !!}", False),
    ("hardcoded-secret", 'aws_secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"', True),
    ("hardcoded-secret", 'API_TOKEN="9f8a7b6c5d4e3f2a1b0c"', False),
    ("yml-secret", "          DB_PASSWORD: password", True),
    ("yml-secret", "  db_password: S3cr3t!x9", False),
    ("inline-dom-sink", "el.innerHTML = '<span class=\"a\">Loading</span>';", True),
    ("inline-dom-sink", 'el.innerHTML = "";', True),
    ("inline-dom-sink", "el.innerHTML = '<b>' + err.message + '</b>';", False),
    ("inline-dom-sink", "el.innerHTML = res.data;", False),
    ("inline-dom-sink", "el.innerHTML = `<b>${name}</b>`;", False),
    ("inline-dom-sink", "document.write(location.hash);", False),
    ("jinja-safe", "var tags = {{ pageTags|json_encode|raw }}", True),
    ("jinja-safe", "{{ data | tojson | safe }}", True),
    ("jinja-safe", "{{ _t('HELP_TEXT')|raw }}", True),
    ("jinja-safe", "{{ xsrf_form_html() | safe }}", True),
    ("jinja-safe", "{{ form_widget(form.name)|raw }}", True),
    ("jinja-safe", "{{ output|raw }}", False),
    ("jinja-safe", "{{ comment.body | safe }}", False),
    ("jinja-safe", "{{ _t('X')|replace({X: userValue})|raw }}", False),
    ("jinja-safe", "{{ _t(userKey)|raw }}", False),
    ("jinja-safe", "{{ a|e|raw }} {{ b|raw }}", False),
    ("jinja-safe", "})|raw }}", False),
    ("jinja-safe", "{% autoescape false %}", False),
]

# (근거 라벨, 코드, 인프라 호출 여부)
STATE_CASES = [
    ("Tpl.execute: setStatus()", "transaction.setStatus(Transaction.SUCCESS);", True),
    ("Tpl.execute: complete()", "transaction.complete();", True),
    ("Auth.is_valid: verify_session()", "return self.verify_session(token) is not None", True),
    ("Login.check: verify()", "if (!$hasher->verify($hash, $plain)) {", True),
    ("home: markdown()", "html = markdown.markdown(text)", True),
    ("H.login: Unlock()", "h.mu.Unlock()", True),
    ("C.q: setStatus()", "response.setStatus(HttpServletResponse.SC_NOT_MODIFIED);", True),
    ("C.create: publishEvent()", "publisher.publishEvent(event);", True),
    ("ws: accept()", "await websocket.accept()", True),
    ("OrderController.pay: approve()", "order.approve();", False),
    ("OrderController.ship: setStatus()", "order.setStatus(OrderStatus.SHIPPED);", False),
    ("Refund.run: refund()", "paymentService.refund(orderId);", False),
    ("Coupon.use: redeem()", "coupon.redeem(user)", False),
    ("Release.publish: publish()", "releaseService.publish(model);", False),
    ("Account.verify: verifyEmail()", "user.verifyEmail(code);", False),
    ("Door.open: unlock()", "account.unlock(userId);", False),
]


# (줄, 파일 경로, 비밀값이 아닌가) — 하드코딩 비밀값 리터럴 규칙 공통
SECRET_VALUE_CASES = [
    ("'description_key': 'modules.utility.hash.md5.output.status.description'},", "src/mod/hash.py", True),
    ("label_key='modules.aws.s3.upload.label',", "src/mod/s3.py", True),
    ("    'password' => 'Jelszó',", "lng/hu.lng.php", True),
    ("'PASSWORD_UPDATED' => 'Wachtwoord',", "lang/app_nl.php", True),
    ("'apikey_reallyadd' => 'really add a new api-key?',", "inc/texts.php", True),
    ('self.api_key_var = "OPENAI_API_KEY"', "app/models.py", True),
    ('signing_secret="YOUR_WEBHOOK_SECRET",', "app/bot.py", True),
    ('password="praison123"', "tools/pg.py", False),
    ("project_api_key='phc_skZpl3eFLQJ4iYjsERNMbCO6jfeSJi2vyZlPahKgxZ7',", "app/telemetry.py", False),
    ("'db_password' => 'S3cr3t!pass',", "config/app.php", False),
    ('API_KEY = "sk-' + 'live-9f8a7b6c5d4e3f2a1b0c"', "app/settings.py", False),
    ('token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123"', "app/settings.py", False),
    ("'secret' => 'hunter2hunter2',", "lib/auth.php", False),
    ('JWT_SECRET = "AKIA_REAL_1234"', "app/settings.py", False),
    ('client_secret="finance-agent-secret",', "app/idp.py", False),
]


def main() -> int:
    errs = []
    for line, rel, benign in SECRET_VALUE_CASES:
        if _not_secret_value(line, rel) != benign:
            errs.append(f"비밀값 리터럴: {'비밀값이 아니라고 봐야' if benign else '보고해야'} 한다 — {rel}: {line}")
    for rid, line, benign in TEMPLATE_CASES:
        if _benign_template_hit(rid, line) != benign:
            errs.append(f"템플릿 {rid}: {'무해로 봐야' if benign else '보고해야'} 한다 — {line}")
    for detail, code, infra in STATE_CASES:
        if _infra_state_action(detail, code) != infra:
            errs.append(f"상태 변경 {detail}: {'인프라 호출로 빼야' if infra else '업무 상태 변경으로 남겨야'} 한다 — {code}")
    from analyzer.code.templates import TEMPLATE_RULES
    url_attr = next(r[3] for r in TEMPLATE_RULES if r[2] == "php-url-attr-escaped")
    for line, want in (("""<a href="<?= htmlspecialchars($_GET['next']) ?>">back</a>""", True),
                       ("""<form action='<?php echo esc_attr($_REQUEST["u"]); ?>'>""", True),
                       ("""<a href="<?= htmlspecialchars($row['url']) ?>">""", False),          # 요청 값이 아님 (저장 값은 값 추적이 본다)
                       ("""<td><?= htmlspecialchars($_GET['q']) ?></td>""", False),              # 본문 자리: HTML 이스케이프로 충분
                       ("""<a href="/list?q=<?= urlencode($_GET['q']) ?>">""", False)):
        if bool(url_attr.search(line)) != want:
            errs.append(f"php-url-attr-escaped: {'보고해야' if want else '보고하지 말아야'} 한다 — {line}")
    errs += run_rule_variants()
    n = len(TEMPLATE_CASES) + len(SECRET_VALUE_CASES) + len(STATE_CASES) + sum(len(v) for v in FILES.values()) + sum(len(v) for v in FLOWS.values())
    if errs:
        print(f"FAIL {len(errs)}/{n}")
        for e in errs:
            print("  " + e)
        return 1
    print(f"OK 변형 테스트 {n}건")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
