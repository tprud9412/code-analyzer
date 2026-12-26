"""고정값만 받는 함수: 서비스 코드가 고정값으로 부르면 후보가 아니고, 부르는 곳이 시험 · 초기 데이터 파일뿐이면 '호출자 없음'(P3)으로 남는다.

  python tests/seed_only_test.py

  STAY   P3 로 남고, 어디서 부르는지 적혀 있어야 한다
  FINE   후보가 아니다 (서비스가 고정값으로만 부른다)
  REAL   요청 값이 들어온다 — P3 이면 안 된다
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import tmpdir

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.code.run import analyze  # noqa: E402

CODE = {
    "py/users.py": '''
import sqlite3


def add_user(name, role):
    db = sqlite3.connect("app.db")
    db.execute("INSERT INTO users (name, role) VALUES ('%s', '%s')" % (name, role))  # STAY
    db.commit()


def add_role(title):
    db = sqlite3.connect("app.db")
    db.execute("INSERT INTO roles (title) VALUES ('%s')" % title)  # FINE
    db.commit()


def add_note(text):
    db = sqlite3.connect("app.db")
    db.execute("INSERT INTO notes (text) VALUES ('%s')" % text)  # REAL
    db.commit()
''',
    "py/db_init.py": '''
from users import add_note, add_role, add_user


def fill():
    for name, role in [("kim", "user"), ("lee", "admin")]:
        add_user(name, role)
    add_role("guest")
    add_note("hello")
''',
    "py/app.py": '''
from flask import Flask, request
from users import add_note, add_role

app = Flask(__name__)


@app.route("/start", methods=["POST"])
def start():
    add_role("member")
    return "ok"


@app.route("/notes", methods=["POST"])
def notes():
    add_note(request.form["text"])
    return "ok"
''',
    "js/users.js": '''
const db = require('./db');

function addUser(name, role) {
  return db.query("INSERT INTO users (name, role) VALUES ('" + name + "', '" + role + "')"); // STAY
}

function addRole(title) {
  return db.query("INSERT INTO roles (title) VALUES ('" + title + "')"); // FINE
}

module.exports = { addUser, addRole };
''',
    "js/db.js": '''
const mysql = require('mysql');
module.exports = mysql.createConnection({ host: 'localhost' });
''',
    "js/seed.js": '''
const { addUser, addRole } = require('./users');

async function main() {
  await addUser('kim', 'user');
  await addRole('guest');
}

main();
''',
    "js/app.js": '''
const express = require('express');
const { addRole } = require('./users');
const app = express();

app.post('/start', async (req, res) => {
  await addRole('member');
  res.end();
});

app.listen(3000);
''',
    "php/src/Users.php": '''<?php
namespace App;

class Users
{
    private $db;

    public function add($name)
    {
        mysqli_query($this->db, "INSERT INTO users (name) VALUES ('" . $name . "')"); // STAY
    }

    public function role($title)
    {
        mysqli_query($this->db, "INSERT INTO roles (title) VALUES ('" . $title . "')"); // FINE
    }
}
''',
    "php/database/seeders/UserSeeder.php": '''<?php
namespace Database\\Seeders;

use App\\Users;

class UserSeeder
{
    public function run()
    {
        $users = new Users();
        $users->add('kim');
        $users->role('guest');
    }
}
''',
    "php/public/start.php": '''<?php
use App\\Users;

$users = new Users();
$users->role('member');
echo 'ok';
''',
    "java/src/main/java/app/UserDao.java": '''
package app;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class UserDao {
    private final JdbcTemplate jdbc;

    public UserDao(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    public void add(String name) {
        jdbc.execute("INSERT INTO users (name) VALUES ('" + name + "')"); // STAY
    }

    public void role(String title) {
        jdbc.execute("INSERT INTO roles (title) VALUES ('" + title + "')"); // FINE
    }
}
''',
    "java/src/main/java/app/DbInitializer.java": '''
package app;

import org.springframework.stereotype.Component;

@Component
public class DbInitializer {
    private final UserDao userDao;

    public DbInitializer(UserDao userDao) { this.userDao = userDao; }

    public void fill() {
        userDao.add("kim");
        userDao.role("guest");
    }
}
''',
    "java/src/main/java/app/StartController.java": '''
package app;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class StartController {
    private final UserDao userDao;

    public StartController(UserDao userDao) { this.userDao = userDao; }

    @PostMapping("/start")
    public void start() { userDao.role("member"); }
}
''',
}


def main() -> int:
    root = tmpdir.make("ca_seed_")
    out = tmpdir.make("ca_seed_o_")
    want = {}
    for name, text in CODE.items():
        p = root / "grp" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.lstrip("\n"), encoding="utf-8")
        for no, line in enumerate(text.lstrip("\n").split("\n"), 1):
            if m := re.search(r"(?:#|//) (STAY|FINE|REAL)$", line):
                want[(name, no)] = m[1]
    analyze(root, out, workers=1)
    got = {}
    for c in json.loads((out / "candidates.json").read_text(encoding="utf-8")) + json.loads((out / "candidates_low.json").read_text(encoding="utf-8")):
        if c["type"] == "INJECTION" and c["cat"] == "SQLI":
            got[(c["file"], c["line"])] = c
    bad = 0
    for at, kind in want.items():
        c = got.get(at)
        ok = c is None if kind == "FINE" else c is not None and (c["priority"] != "P3" if kind == "REAL" else
                                                                 c["priority"] == "P3" and any("초기 데이터 파일뿐" in f for f in c["flags"]))
        bad += not ok
        if not ok:
            print("틀림", kind, at, c and (c["priority"], c["flags"]))
    print(f"고정값만 받는 함수 {len(want)}곳, 틀린 것 {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
