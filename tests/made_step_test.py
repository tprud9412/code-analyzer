"""위험한 글(명령 · SQL · 주소)을 다른 함수가 만들어 돌려줄 때, 추적 경로에 그 함수와 이어 붙이는 줄이 나오는가 (analyzer/code/trace.py `_composers`).

  부른 곳만 보여 주면 고칠 자리가 보이지 않는다: ssh.exec(buildDump(options)). 표본은 이 시험을 위해 지어낸 것이다.
  소스의 `= 이름` 표시가 있는 줄이 경로에 나와야 할 자리다. `이름` 은 그 값을 쓰는 위험한 줄에 붙인 `! 이름` 과 짝이다.

  python tests/made_step_test.py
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
    "js": {"package.json": '{"name":"js","dependencies":{"express":"4"}}', "app.js": """const express = require('express');
const { exec } = require('child_process');
const { dump, restore, list, tidy, pick } = require('./build');
const app = express();
app.get('/dump', (req, res) => {
  const command = dump({ user: req.query.user, db: req.query.db });
  exec(command, (e, out) => res.json({ out }));                                   //! dump
});
app.get('/restore', (req, res) => {
  exec(restore(req.query.file), (e, out) => res.json({ out }));                   //! restore
});
app.get('/list', (req, res) => {
  let cmd;
  if (req.query.kind === 'a') cmd = list(req.query.db);
  else cmd = 'ls';
  run(cmd, res);
});
function run(line, res) {
  exec(line, (e, out) => res.json({ out }));                                      //! list
}
app.get('/plain', (req, res) => {
  exec('ls ' + tidy(req.query.dir), (e, out) => res.json({ out }));               //! none
});
app.get('/pick', (req, res) => {
  const o = pick(req.query.dir);
  exec('ls ' + o.dir, (e, out) => res.json({ out }));                             //! none
});
app.listen(3000);
""", "build.js": """function dump(options) {
  const { user, db } = options;
  let command = 'mysqldump';
  if (user) command += ` -u${user}`;                                              //= dump
  command += ` ${db}`;
  return command;
}
const restore = (file) => `gunzip -c "${file}" | mysql`;                          //= restore
function list(db) {
  const base = 'mysql -N -e ';
  return base + '"SHOW TABLES FROM ' + db + '"';                                  //= list
}
function tidy(dir) {
  const d = dir.trim();
  return d;
}
function pick(dir) {
  return { "dir": dir, "at": 1 };
}
module.exports = { dump, restore, list, tidy, pick };
"""},
    "py": {"requirements.txt": "flask\n", "app.py": """import os
import sqlite3
from flask import Flask, request
from build import where, wrap, same

app = Flask(__name__)
db = sqlite3.connect("x.db")


@app.route("/find")
def find():
    sql = where(request.args["name"])
    return str(db.execute(sql).fetchall())                                        #! where


@app.route("/run")
def run():
    os.system(wrap(cmd=request.args["cmd"]))                                      #! wrap
    return "ok"


@app.route("/same")
def as_is():
    os.system("ls " + same(request.args["d"]))                                    #! none
    return "ok"
""", "build.py": """def where(name):
    parts = ["SELECT * FROM users"]
    cond = f"name = '{name}'"                                                     #= where
    parts.append("WHERE " + cond)
    return " ".join(parts)


def wrap(host="a", cmd=""):
    return "ssh %s '%s'" % (host, cmd)                                            #= wrap


def same(d):
    d = d.strip()
    return d
"""},
    "go": {"go.mod": "module x\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.0\n", "main.go": """package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/ping", ping)
	r.Run(":8080")
}

func ping(c *gin.Context) {
	line := pingLine(c.Query("host"))
	out, _ := exec.Command("sh", "-c", line).Output()                             //! ping
	c.String(200, string(out))
}
""", "build.go": """package main

import "fmt"

func pingLine(host string) string {
	return fmt.Sprintf("ping -c 1 %s", host)                                      //= ping
}
"""},
    "java": {"pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version></dependency></dependencies></project>",
             "src/main/java/a/FindController.java": """package a;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class FindController {
    private final JdbcTemplate jdbc;

    public FindController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @GetMapping("/find")
    public Object find(@RequestParam String name) {
        String sql = Sql.byName(name);
        return jdbc.queryForList(sql);                                            //! byName
    }
}
""", "src/main/java/a/Sql.java": """package a;

public class Sql {
    public static String byName(String name) {
        String head = "SELECT * FROM users";
        return head + " WHERE name = '" + name + "'";                             //= byName
    }
}
"""},
    "php": {"index.php": """<?php
require 'lib.php';
$line = convertLine($_GET['file'], 'png');
echo shell_exec($line);                                                           //! convert
""", "lib.php": """<?php
function convertLine($file, $type) {
    $out = '/tmp/out.' . $type;
    return "convert $file $out";                                                  //= convert
}
"""},
}

# 이름은 라이브러리의 안전한 함수와 같은 저장소 함수들. `? 열림` 은 거르지 않는 것, `? 막힘` 은 정말 거르는 것
NAMES = {
    "own_py": {"requirements.txt": "flask\n", "app.py": """import os
import sqlite3
from flask import Flask, request
from own import filter, order_by, quote, where

app = Flask(__name__)
db = sqlite3.connect("x.db")


@app.route("/a")
def a():
    return str(db.execute(where(request.args["name"])).fetchall())                #? 열림


@app.route("/b")
def b():
    return str(db.execute("SELECT * FROM t " + order_by(request.args["by"])).fetchall())  #? 막힘


@app.route("/c")
def c():
    return str(db.execute(filter(request.args["name"])).fetchall())               #? 막힘
""", "own.py": """def where(name):
    return f"SELECT * FROM t WHERE name = '{name}'"


def order_by(col):
    if col not in ("id", "name"):
        col = "id"
    return f"ORDER BY {col}"


def filter(name):
    safe = name.replace("'", "''")
    return f"SELECT * FROM t WHERE name = '{safe}'"


def quote(x):
    return x
"""},
    "own_js": {"package.json": '{"name":"o","dependencies":{"express":"4"}}', "app.js": """const express = require('express');
const { escapeHtml, sanitize } = require('./own');
const app = express();
app.get('/a', (req, res) => {
  res.send(escapeHtml(req.query.name));                                           //? 열림
});
app.get('/b', (req, res) => {
  res.send(sanitize(req.query.name));                                             //? 막힘
});
app.listen(3000);
""", "own.js": """function escapeHtml(s) {
  return '<b>' + s + '</b>';
}
function sanitize(s) {
  return '<b>' + s.replace(/&/g, '&amp;').replace(/</g, '&lt;') + '</b>';
}
module.exports = { escapeHtml, sanitize };
"""},
}


def marks(sign: str) -> dict:
    out: dict = {}
    for repo, files in SRC.items():
        for f, text in files.items():
            for n, ln in enumerate(text.split("\n"), 1):
                m = re.search(r"(?://|#)" + sign + r" (\w+)$", ln)
                if m:
                    out.setdefault((repo, m.group(1)), []).append((f, n))
    return out


def main() -> int:
    root = tmpdir.make("ca_made_")
    for repo, files in {**SRC, **NAMES}.items():
        for f, text in files.items():
            p = root / "src" / repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(root / "src"), "--out", str(root / "out"), "--workers", "1"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", cwd=ROOT)
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-3000:])
        return 1
    found = json.loads((root / "out" / "findings.json").read_text(encoding="utf-8"))
    found = found if isinstance(found, list) else found["findings"]
    want, sinks, bad, seen = marks("="), marks("!"), [], 0
    for (repo, name), at in sinks.items():
        for f, n in at:
            rows = [x for x in found if x["sink"]["repo"] == repo and x["sink"]["file"] == f and x["sink"]["line"] == n]
            made = {(s["file"], s["line"]) for x in rows for s in x["paths"][0]["steps"] if s["kind"] == "made"}
            seen += 1
            if not rows:
                bad.append(f"{repo} {f}:{n} 위험한 줄이 결과에 없다")
            elif made != set(want.get((repo, name), ())):
                bad.append(f"{repo} {f}:{n} 값을 만드는 함수: {sorted(made)}  나와야 할 것 {want.get((repo, name), [])}")
    for repo, files in NAMES.items():
        for f, text in files.items():
            for n, ln in enumerate(text.split("\n"), 1):
                m = re.search(r"(?://|#)\? (열림|막힘)$", ln)
                if m:
                    seen += 1
                    says = {x["verdict"] for x in found if x["sink"]["repo"] == repo and x["sink"]["file"] == f and x["sink"]["line"] == n}
                    if bool(says - {"SANITIZED"}) != (m.group(1) == "열림"):
                        bad.append(f"{repo} {f}:{n} {says or '결과 없음'} (맞는 답: {m.group(1)})")
    if any("by" in s for x in found for p in x["paths"] for s in p["steps"]):
        bad.append("추적용 임시 값이 결과에 남았다")
    cands = json.loads((root / "out" / "candidates.json").read_text(encoding="utf-8"))
    cands = cands if isinstance(cands, list) else cands["candidates"]
    if not any(e["kind"] == "path:made" and e["file"] == "build.js" for c in cands for e in c["evidence"]):
        bad.append("후보의 근거에 값을 만드는 함수가 없다")
    print("\n".join(bad))
    print(f"글을 만드는 함수가 따로 있는 표본 {seen}곳, 틀린 것 {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
