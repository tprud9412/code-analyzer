"""정해 둔 표에서 고른 값은 보낸 값이 아니다: COLS[req.query.sort] 는 표에 적힌 것 가운데 하나다 (analyzer/code/lookups.py).

  표에 보낸 값이 섞이면(m = {a: req.query.x} · cache[k] = v) 그대로 위험하고, 표를 통과한 값을 쓰는 것과 표에 있는지만 묻고 보낸 값을 쓰는 것도 가른다.
  줄 끝의 `! SQLI` 는 잡아야 할 줄, 표시가 없는 줄은 잡으면 안 되는 줄이다. `? SQLI` 는 아직 못 가르는 것을 알고 남겨 둔 줄로, 맞고 틀림에 넣지 않는다:
    js 15  if (!COLS[req.query.s]) return …; 뒤에 req.query.s 를 바로 쓴다 (안전한데 잡는다 — 변수에 담으면 가른다)
    js 18  require('./cols').SORTS[…] 처럼 불러오면서 바로 고른다 (안전한데 잡는다)
    cs 20  new Dictionary { ["a"] = s } 로 보낸 값을 담은 표 (위험한데 놓친다)
  표본은 이 시험을 위해 지어낸 것이다.

  python tests/lookups_test.py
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
    "dyn": {
        "composer.json": """{"require": {"php": "8"}}
""",
        "pick.php": """<?php
$f = $_GET['f'];
$f($_GET['x']);  //! CODE
$_POST['g']($_POST['y']);  //! CODE
function run($name) { $name(); }  //! CODE
run($_REQUEST['h']);
$clean = function ($v) { return trim($v); };
echo htmlspecialchars($clean($_GET['z']));
$t = 'strtoupper';
echo htmlspecialchars($t($_GET['z']));
$allowed = ['a' => 'strtolower', 'b' => 'trim'];
$h = $allowed[$_GET['k']] ?? 'trim';
echo htmlspecialchars($h($_GET['z']));
""",
        "help.php": """<?php
class Help {
    function run() {
        $set = $GLOBALS['TL_DCA'][$_GET['table']]['fields'][$_GET['field']];
        $cls = $set['options_callback'][0];
        $m = $set['options_callback'][1];
        $obj = new $cls();
        echo htmlspecialchars($obj->$m());
    }
    function direct() { $m = $_GET['m']; $this->$m(); }  //! REFLECT
    function pair() { $pair = $_GET['pair']; $m = $pair[0]; $this->$m(); }  //! REFLECT
}
$h = new Help();
$h->run();
$h->direct();
$h->pair();
""",
        "view.php": """<p><?php $_($_GET['name']); ?></p>
<p><?php $_($order->status); ?></p>
""",
    },
    "cs": {
        "cs.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        "MapController.cs": """using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using System.Collections.Generic;
[ApiController]
public class MapController : ControllerBase {
    static readonly Dictionary<string, string> Cols = new() { ["a"] = "name", ["b"] = "age" };
    [HttpGet("one")]
    public object One(string s) {
        var c = Cols[s];
        return new SqlCommand("SELECT * FROM t ORDER BY " + c, null).ExecuteReader();
    }
    [HttpGet("two")]
    public object Two(string s) {
        if (!Cols.TryGetValue(s, out var c)) c = "name";
        return new SqlCommand("SELECT * FROM t ORDER BY " + c, null).ExecuteReader();
    }
    [HttpGet("bad1")]
    public object Bad1(string s) {
        var m = new Dictionary<string, string> { ["a"] = s };
        return new SqlCommand("SELECT * FROM t ORDER BY " + m["a"], null).ExecuteReader();  //? SQLI
    }
}
""",
    },
    "go": {
        "go.mod": """module go

go 1.22
""",
        "main.go": """package main

import (
	"database/sql"
	"net/http"
)

var cols = map[string]string{"a": "name", "b": "age"}
var db *sql.DB

func one(w http.ResponseWriter, r *http.Request) {
	c := cols[r.URL.Query().Get("s")]
	db.Query("SELECT * FROM t ORDER BY " + c)
}

func two(w http.ResponseWriter, r *http.Request) {
	c, ok := cols[r.URL.Query().Get("s")]
	if !ok {
		c = "name"
	}
	db.Query("SELECT * FROM t ORDER BY " + c)
}

func bad1(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"a": r.URL.Query().Get("x")}
	db.Query("SELECT * FROM t ORDER BY " + m[r.URL.Query().Get("s")])  //! SQLI
}

func main() {
	http.HandleFunc("/one", one)
	http.HandleFunc("/two", two)
	http.HandleFunc("/bad1", bad1)
	http.ListenAndServe(":80", nil)
}
""",
        "more.go": """package main

import "net/http"

type sorter struct{ by map[string]string }

var allowed = map[string]bool{"name": true}
var cache = map[string]string{}

func ok3(w http.ResponseWriter, r *http.Request) {
	s := r.URL.Query().Get("s")
	if !allowed[s] {
		return
	}
	db.Query("SELECT * FROM t ORDER BY " + s)
}

func keep(k, v string) { cache[k] = v }

func bad4(w http.ResponseWriter, r *http.Request) {
	db.Query("SELECT * FROM t ORDER BY " + cache[r.URL.Query().Get("s")])  //! SQLI
}

func init() {
	http.HandleFunc("/ok3", ok3)
	http.HandleFunc("/bad4", bad4)
}
""",
    },
    "java": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>
""",
        "src/main/java/com/m/MapController.java": """package com.m;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class MapController {
    private static final Map<String, String> COLS = Map.of("a", "name", "b", "age");
    private JdbcTemplate jdbc;

    @GetMapping("/one")
    public Object one(@RequestParam String s) {
        String c = COLS.get(s);
        return jdbc.queryForList("SELECT * FROM t ORDER BY " + c);
    }

    @GetMapping("/two")
    public Object two(@RequestParam String s) {
        return jdbc.queryForList("SELECT * FROM t ORDER BY " + COLS.getOrDefault(s, "name"));
    }

    @GetMapping("/bad1")
    public Object bad1(@RequestParam String s) {
        return jdbc.queryForList("SELECT * FROM t ORDER BY " + COLS.getOrDefault(s, s));  //! SQLI
    }
}
""",
    },
    "js": {
        "app.js": """const express = require('express');
const mysql = require('mysql2');
const db = mysql.createPool({ host: 'db' });
const app = express();
const COLS = { a: 'name', b: 'age' };
const ORDERS = { up: 'ASC', down: 'DESC' };
const loose = { a: 'name' };
app.get('/one', (req, res) => { const c = COLS[req.query.s]; db.query("SELECT * FROM t ORDER BY " + c, (e, r) => res.json(r)); });
app.get('/two', (req, res) => { db.query("SELECT * FROM t ORDER BY " + (COLS[req.query.s] || 'name') + ' ' + ORDERS[req.query.o], (e, r) => res.json(r)); });
app.get('/three', (req, res) => { const m = { a: 'x', b: 'y' }; const c = m[req.query.s] ?? 'x'; db.query("SELECT * FROM t ORDER BY " + c, (e, r) => res.json(r)); });
app.get('/bad1', (req, res) => { const c = COLS[req.query.s] || req.query.s; db.query("SELECT * FROM t ORDER BY " + c, (e, r) => res.json(r)); });  //! SQLI
app.get('/bad2', (req, res) => { loose[req.query.k] = req.query.v; db.query("SELECT * FROM t ORDER BY " + loose[req.query.s], (e, r) => res.json(r)); });  //! SQLI
app.get('/bad3', (req, res) => { const m = { a: req.query.x }; db.query("SELECT * FROM t ORDER BY " + m[req.query.s], (e, r) => res.json(r)); });  //! SQLI
const guardOnly = { a: 1, b: 2 };
app.get('/ok4', (req, res) => { if (!COLS[req.query.s]) return res.status(400).end(); db.query("SELECT * FROM t ORDER BY " + req.query.s, (e, r) => res.json(r)); });  //? SQLI
app.get('/ok5', (req, res) => { const s = req.query.s; if (!(s in guardOnly)) return res.status(400).end(); db.query("SELECT * FROM t ORDER BY " + s, (e, r) => res.json(r)); });
app.get('/ok6', (req, res) => { const { s } = req.query; const col = Object.freeze({ a: { sql: 'x' } })[s]; db.query("SELECT * FROM t ORDER BY " + col.sql, (e, r) => res.json(r)); });
app.get('/ok7', (req, res) => { const pick = require('./cols').SORTS[req.query.s]; db.query("SELECT * FROM t ORDER BY " + pick, (e, r) => res.json(r)); });  //? SQLI
const { SORTS, late } = require('./cols');
app.get('/ok8', (req, res) => { db.query("SELECT * FROM t ORDER BY " + SORTS[req.query.s].sql + ' ' + (req.query.d === 'x' ? 'ASC' : 'DESC'), (e, r) => res.json(r)); });
app.get('/bad9', (req, res) => { db.query("SELECT * FROM t ORDER BY " + late[req.query.s], (e, r) => res.json(r)); });  //! SQLI
""",
        "cols.js": """const SORTS = {
  name: { sql: 'name' },
  age: { sql: 'age' },
};
const late = { a: 'b' };
function remember(req) { late[req.query.k] = req.query.v; }
module.exports = { SORTS, late, remember };
""",
        "package.json": """{"name":"js","dependencies":{"express":"4","mysql2":"3"}}
""",
    },
    "php": {
        "bad1.php": """<?php
$cols = ['a' => $_GET['x']];
mysqli_query($db, "SELECT * FROM t ORDER BY " . $cols[$_GET['s']]);  //! SQLI
""",
        "bad2.php": """<?php
$cols = ['a' => 'name'];
$cols[$_GET['k']] = $_GET['v'];
mysqli_query($db, "SELECT * FROM t ORDER BY " . $cols[$_GET['s']]);  //! SQLI
""",
        "bad7.php": """<?php
$s = $_GET['s'];
$map = load_map($_GET['m']);
if (isset($map[$s])) { mysqli_query($db, "SELECT * FROM t ORDER BY " . $map[$s]); }  //! SQLI
""",
        "composer.json": """{"require": {"php": "8"}}
""",
        "ok5.php": """<?php
$cols = array('a' => 1, 'b' => 2);
$s = $_GET['s'];
if (!isset($cols[$s])) { die('no'); }
mysqli_query($db, "SELECT * FROM t ORDER BY " . $s);
""",
        "ok6.php": """<?php
$s = $_GET['s'];
$map = ['a' => 'x'];
if (isset($map[$s])) { mysqli_query($db, "SELECT * FROM t ORDER BY " . $s); }
include __DIR__ . '/pages/' . ['home' => 'home.php', 'about' => 'about.php'][$_GET['p']];
""",
        "one.php": """<?php
$cols = ['a' => 'name', 'b' => 'age'];
$c = $cols[$_GET['s']] ?? 'name';
mysqli_query($db, "SELECT * FROM t ORDER BY " . $c);
""",
        "two.php": """<?php
class Two { const COLS = ['a' => 'name']; private $m = ['x' => 'y'];
  function go($db) { mysqli_query($db, "SELECT * FROM t ORDER BY " . self::COLS[$_GET['s']]); }
  function gm($db) { mysqli_query($db, "SELECT * FROM t ORDER BY " . $this->m[$_GET['s']]); } }
(new Two())->go($db);
(new Two())->gm($db);
""",
    },
    "py": {
        "app.py": """import sqlite3
from flask import Flask, request
app = Flask(__name__)
COLS = {"a": "name", "b": "age"}


@app.get("/one")
def one():
    c = COLS[request.args["s"]]
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + c).fetchall())


@app.get("/two")
def two():
    m = {"a": "name"}
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + m.get(request.args["s"], "name")).fetchall())


@app.get("/three")
def three():
    c = COLS.get(request.args["s"], "name")
    return str(sqlite3.connect("x").execute(f"SELECT * FROM t ORDER BY {c}").fetchall())


@app.get("/bad1")
def bad1():
    c = COLS.get(request.args["s"], request.args["s"])
    return str(sqlite3.connect("x").execute(f"SELECT * FROM t ORDER BY {c}").fetchall())  #! SQLI


@app.get("/bad2")
def bad2():
    m = {"a": request.args["x"]}
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + m[request.args["s"]]).fetchall())  #! SQLI
""",
        "consts.py": """SORTS = {"name": "name", "age": "age"}
seen = {}


def remember(k, v):
    seen[k] = v
""",
        "more.py": """import sqlite3
from flask import request
from app import app
from consts import SORTS, seen


@app.get("/ok4")
def ok4():
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + SORTS[request.args["s"]]).fetchall())


@app.get("/ok5")
def ok5():
    s = request.args["s"]
    if s not in SORTS:
        return "no"
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + s).fetchall())


@app.get("/bad6")
def bad6():
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + seen[request.args["s"]]).fetchall())  #! SQLI


@app.get("/bad7")
def bad7():
    rows = request.args
    return str(sqlite3.connect("x").execute("SELECT * FROM t ORDER BY " + rows[request.args["s"]]).fetchall())  #! SQLI
""",
        "requirements.txt": """flask==3.0
""",
    },
    "rb": {
        "app.rb": """require 'sinatra'
COLS = { 'a' => 'name', 'b' => 'age' }.freeze
get '/one' do
  c = COLS[params[:s]]
  DB.execute("SELECT * FROM t ORDER BY #{c}")
end
get '/two' do
  c = COLS.fetch(params[:s], 'name')
  DB.execute("SELECT * FROM t ORDER BY #{c}")
end
get '/bad1' do
  c = COLS[params[:s]] || params[:s]
  DB.execute("SELECT * FROM t ORDER BY #{c}")  #! SQLI
end
""",
        "Gemfile": """gem 'sinatra'
gem 'sqlite3'
""",
        "more.rb": """require 'sinatra'
SORT = %w[name age].freeze
get '/ok3' do
  DB.execute("SELECT * FROM t ORDER BY #{SORT[params[:i].to_i]}")
end
get '/ok4' do
  tables = { 'a' => 'users' }
  DB.execute("SELECT * FROM #{tables[params[:t]]}")
end
get '/bad5' do
  tables = { 'a' => params[:x] }
  DB.execute("SELECT * FROM #{tables[params[:t]]}")  #! SQLI
end
""",
    },
}


def main() -> int:
    root = tmpdir.make("ca_look_")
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
    got = {(x["sink"]["repo"], x["sink"]["file"], x["sink"]["line"], x["sink"]["cat"]) for x in found if x["sink"]["cat"] in ("SQLI", "CODE", "LFI", "REFLECT") and x["verdict"] != "SANITIZED"}
    want, left, safe = set(), set(), 0
    for repo, files in SRC.items():
        for f, text in files.items():
            for n, ln in enumerate(text.split("\n"), 1):
                m = re.search(r"  (?://|#)([!?]) (\w+)$", ln)
                if m:
                    (want if m.group(1) == "!" else left).add((repo, f, n, m.group(2)))
                elif re.search(r"SELECT|include |htmlspecialchars", ln):
                    safe += 1
    bad = [f"놓침 {x}" for x in sorted(want - got)] + [f"헛것 {x}" for x in sorted(got - want - left)]
    print("\n".join(bad))
    print(f"정해 둔 표에서 고르기: 위험한 줄 {len(want)}곳, 안전한 줄 {safe}곳, 틀린 것 {len(bad)} (알고 남겨 둔 것 {len(left)}곳)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
