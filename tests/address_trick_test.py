"""주소를 다르게 적어 로그인 확인을 지나가는 검사를 찾는가 (CWE-289 · 180 · 178).

  if (!req.url.includes('/login') && !user) deny      req.url 에는 ? 뒤까지 들어 있다 → /admin?x=/login
  if (uri.endsWith(".css")) chain.doFilter(…)         getRequestURI() 에는 ; 뒤까지 들어 있다 → /admin;.css
  if (req.path.startsWith('/admin') && !user) deny    익스프레스는 대소문자를 가리지 않는다 → /ADMIN

같은 뜻이지만 막히는 것(req.path · getServletPath() · 소문자로 바꾼 뒤 견주기 · 스프링 시큐리티의 방화벽)은 말하지 않아야 한다."""
from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

import tmpdir

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
sys.stdout.reconfigure(encoding="utf-8")

# WANT: {이름: (방법, 보낼 주소에 들어 있어야 하는 글)}. None 이면 말하지 않아야 한다
SRC, WANT = {}, {}
_EX = r'''
=== package.json
{"name": "desk", "dependencies": {"express": "4.18.0", "express-session": "1.17.0"}}
=== app.js
const express = require('express');
const session = require('express-session');
const { run } = require('./db');
const app = express();
app.use(session({ secret: process.env.KEY }));
app.use((req, res, next) => {
  GATE
  next();
});
app.get('/admin/staff', (req, res) => { res.json(run('select * from staff')); });
app.delete('/admin/desks/:id', (req, res) => { res.json(run('delete from desk where id = ?', [req.params.id])); });
app.post('/login', (req, res) => { res.json({ ok: true }); });
app.listen(3000);
=== db.js
const sqlite = require('better-sqlite3')('desk.db');
exports.run = (sql, args) => sqlite.prepare(sql).all(...(args || []));
'''
def ex(name, gate, want):
    SRC[name], WANT[name] = _EX.replace("GATE", gate), want
ex("url_has", "if (!req.session.memberId && !req.url.includes('/login')) return res.redirect('/login');", ("query", "?x=/login"))
ex("orig_ends", "if (req.originalUrl.endsWith('.css')) return next();\n  if (!req.session.memberId) return res.status(401).end();", ("query", "?x=.css"))
ex("path_has", "if (!req.session.memberId && !req.path.includes('/login')) return res.redirect('/login');", None)
ex("url_cut", "const p = req.url.split('?')[0];\n  if (!req.session.memberId && !p.includes('/login')) return res.redirect('/login');", None)
ex("url_new", "const p = new URL(req.url, 'http://x').pathname;\n  if (!req.session.memberId && !p.endsWith('/login')) return res.redirect('/login');", None)
ex("url_equal", "if (!req.session.memberId && req.url !== '/login') return res.redirect('/login');", None)
ex("case_only", "if (req.path.startsWith('/admin') && !req.session.memberId) return res.redirect('/login');", ("case", "/ADMIN/"))
ex("case_low", "if (req.path.toLowerCase().startsWith('/admin') && !req.session.memberId) return res.redirect('/login');", None)
ex("case_rx", "if (/^\\/admin/i.test(req.path) && !req.session.memberId) return res.redirect('/login');", None)
ex("case_rx2", "if (/^\\/admin/.test(req.path) && !req.session.memberId) return res.redirect('/login');", ("case", "/ADMIN/"))
ex("slash_eq", "if (req.path.toLowerCase() === '/admin/staff' && !req.session.memberId) return res.redirect('/login');", ("slash", "/admin/staff/"))
_JV = r'''
=== build.gradle
dependencies { implementation 'org.springframework.boot:spring-boot-starter-web:3.2.0' }
=== src/main/java/kr/desk/DeskApplication.java
package kr.desk;
@SpringBootApplication
public class DeskApplication { public static void main(String[] a) { SpringApplication.run(DeskApplication.class, a); } }
=== src/main/java/kr/desk/StaffFilter.java
package kr.desk;
import jakarta.servlet.*;
import jakarta.servlet.http.*;
import org.springframework.web.filter.OncePerRequestFilter;
@Component
public class StaffFilter extends OncePerRequestFilter {
  @Override
  protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain) throws ServletException, IOException {
    GATE
    chain.doFilter(req, res);
  }
}
=== src/main/java/kr/desk/DeskController.java
package kr.desk;
import org.springframework.web.bind.annotation.*;
@RestController
public class DeskController {
  private final DeskRepository desks;
  public DeskController(DeskRepository desks) { this.desks = desks; }
  @GetMapping("/admin/staff") public Object list() { return desks.findAll(); }
  @DeleteMapping("/admin/desks/{id}") public void drop(@PathVariable Long id) { desks.deleteById(id); }
  @PostMapping("/login") public String login() { return "ok"; }
}
=== src/main/java/kr/desk/DeskRepository.java
package kr.desk;
public interface DeskRepository extends JpaRepository<Desk, Long> {}
'''
def jv(name, gate, want, more=""):
    SRC[name], WANT[name] = _JV.replace("GATE", gate) + more, want
_NO = "if (req.getSession().getAttribute(\"member\") == null) { res.sendError(401); return; }"
jv("uri_ends", "if (req.getRequestURI().endsWith(\".css\")) { chain.doFilter(req, res); return; }\n    " + _NO, ("param", ";.css"))
jv("uri_has", "String uri = req.getRequestURI();\n    if (uri.contains(\"login\")) { chain.doFilter(req, res); return; }\n    " + _NO, ("param", ";login"))
jv("uri_index", "String uri = req.getRequestURI();\n    if (uri.indexOf(\"login\") > -1) { chain.doFilter(req, res); return; }\n    " + _NO, ("param", ";login"))
jv("srv_ends", "if (req.getServletPath().endsWith(\".css\")) { chain.doFilter(req, res); return; }\n    " + _NO, None)
jv("uri_starts", "if (req.getRequestURI().startsWith(\"/login\")) { chain.doFilter(req, res); return; }\n    " + _NO, None)
jv("uri_shut", "if (req.getRequestURI().startsWith(\"/admin\") && req.getSession().getAttribute(\"member\") == null) { res.sendError(401); return; }", ("encode", "/%61dmin/"))
jv("srv_shut", "if (req.getServletPath().startsWith(\"/admin\") && req.getSession().getAttribute(\"member\") == null) { res.sendError(401); return; }", None)
jv("uri_semi", "if (req.getRequestURI().contains(\";\")) { res.sendError(400); return; }\n    if (req.getRequestURI().endsWith(\".css\")) { chain.doFilter(req, res); return; }\n    " + _NO, None)
jv("uri_dec", "String uri = URLDecoder.decode(req.getRequestURI(), \"UTF-8\");\n    if (uri.startsWith(\"/admin\") && req.getSession().getAttribute(\"member\") == null) { res.sendError(401); return; }", None)
jv("uri_fire", "if (req.getRequestURI().endsWith(\".css\")) { chain.doFilter(req, res); return; }\n    " + _NO, None, r'''
=== src/main/java/kr/desk/SecurityConfig.java
package kr.desk;
@Configuration
@EnableWebSecurity
public class SecurityConfig {
  @Bean public SecurityFilterChain chain(HttpSecurity http) throws Exception { return http.csrf(c -> c.disable()).formLogin(f -> f.disable()).build(); }
}
''')
_PHP = r'''
=== inc/common.php
<?php
session_start();
$db = new PDO('mysql:host=localhost;dbname=desk', 'u', getenv('PW'));
GATE
=== desk/list.php
<?php
require_once __DIR__ . '/../inc/common.php';
$rows = $db->query('select * from desk')->fetchAll();
echo json_encode($rows);
=== desk/drop.php
<?php
require_once __DIR__ . '/../inc/common.php';
$st = $db->prepare('delete from desk where id = ?');
$st->execute([$_POST['id']]);
=== login.php
<?php
require_once __DIR__ . '/inc/common.php';
$st = $db->prepare('select * from member where name = ?');
$st->execute([$_POST['name']]);
echo 'ok';
'''
def php(name, gate, want):
    SRC[name], WANT[name] = _PHP.replace("GATE", gate), want
php("php_self", "$open = array('login.php', 'join.php');\nif (!in_array(basename($_SERVER['PHP_SELF']), $open) && !isset($_SESSION['member'])) {\n  header('Location: /login.php');\n  exit;\n}", ("info", "/login.php"))
php("php_script", "$open = array('login.php', 'join.php');\nif (!in_array(basename($_SERVER['SCRIPT_NAME']), $open) && !isset($_SESSION['member'])) {\n  header('Location: /login.php');\n  exit;\n}", None)
php("php_uri", "if (strpos($_SERVER['REQUEST_URI'], 'login') === false && !isset($_SESSION['member'])) {\n  header('Location: /login.php');\n  exit;\n}", ("query", "?x=login"))
_PY = r'''
=== requirements.txt
flask==3.0.0
=== app.py
import sqlite3
from flask import Flask, request, session, redirect
app = Flask(__name__)

@app.before_request
def gate():
    GATE

@app.route("/admin/staff")
def staff():
    return sqlite3.connect("d.db").execute("select * from staff").fetchall()

@app.route("/admin/desks/<int:id>", methods=["DELETE"])
def drop(id):
    sqlite3.connect("d.db").execute("delete from desk where id = ?", (id,))
    return "ok"

@app.route("/login", methods=["POST"])
def login():
    return "ok"
'''
def py(name, gate, want):
    SRC[name], WANT[name] = _PY.replace("GATE", gate), want
py("py_url", "if \"/login\" not in request.url and \"member\" not in session:\n        return redirect(\"/login\")", ("query", "?x=/login"))
py("py_full", "if request.full_path.endswith(\".css\"):\n        return None\n    if \"member\" not in session:\n        return redirect(\"/login\")", ("query", "?x=.css"))
py("py_path", "if \"/login\" not in request.path and \"member\" not in session:\n        return redirect(\"/login\")", None)
_CS = r'''
=== Desk.csproj
<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
=== Program.cs
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseSession();
app.Use(async (context, next) => {
    GATE
    await next();
});
app.MapControllers();
app.Run();
=== DeskController.cs
using Microsoft.AspNetCore.Mvc;
[ApiController]
public class DeskController : ControllerBase {
    private readonly DeskDb _db;
    public DeskController(DeskDb db) { _db = db; }
    [HttpGet("/admin/staff")] public IActionResult Staff() { return Ok(_db.Staff.ToList()); }
    [HttpDelete("/admin/desks/{id}")] public IActionResult Drop(int id) { _db.Desks.Remove(_db.Desks.Find(id)); _db.SaveChanges(); return Ok(); }
    [HttpPost("/login")] public IActionResult Login() { return Ok(); }
}
'''
def cs(name, gate, want):
    SRC[name], WANT[name] = _CS.replace("GATE", gate), want
cs("cs_value", "if (context.Request.Path.Value.StartsWith(\"/admin\") && context.Session.GetString(\"member\") == null) { context.Response.StatusCode = 401; return; }", ("case", "/ADMIN/"))
cs("cs_ignore", "if (context.Request.Path.Value.StartsWith(\"/admin\", StringComparison.OrdinalIgnoreCase) && context.Session.GetString(\"member\") == null) { context.Response.StatusCode = 401; return; }", None)
cs("cs_segs", "if (context.Request.Path.StartsWithSegments(\"/admin\") && context.Session.GetString(\"member\") == null) { context.Response.StatusCode = 401; return; }", None)


def main() -> int:
    from gate_off_test import graph_of, write

    from analyzer.code.logic import analyze_logic
    from analyzer.common import FAULTS
    bad = 0
    with tmpdir.folder("ca_trick_") as td:
        for name, text in SRC.items():
            top = Path(td) / name
            write(top, text)
            del FAULTS[:]
            g = graph_of(top, Path(td) / ("c_" + name))
            with contextlib.redirect_stdout(io.StringIO()):
                got = [c for c in analyze_logic(g) if c["facts"].get("trick")]
            want = WANT[name]
            ok = not got if want is None else len(got) == 1 and got[0]["facts"]["trick"] == want[0] and want[1] in got[0]["request_template"].split("\n")[0] and "cookie:" not in got[0]["request_template"].lower()
            if not ok or FAULTS:
                bad += 1
                print(f"{name}: {want} 이어야 하는데 {[(c['facts']['trick'], c['facts']['sent']) for c in got]}", FAULTS[:2] or "")
    print(f"\n주소를 다르게 적어 지나가는 검사: {len(SRC)}개 가운데 틀린 것 {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
