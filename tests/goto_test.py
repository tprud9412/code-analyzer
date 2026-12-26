"""브라우저를 다른 주소로 보내는 자리(Open Redirect): 주소의 앞부분을 보낸 쪽이 정할 때만 다른 사이트로 간다.

`/login?next=` 뒤에 붙인 값, 번호를 끼운 `/items/${id}`, 이름으로 만든 주소(url_for · route · item_path)는 이 사이트 안에 머문다.
줄 끝에 `BAD` 를 적은 줄만 후보로 나와야 한다.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import tmpdir

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")
from analyzer.code.outgoing import heads

CASES = [  # (언어, 이동할 주소의 식, 다른 사이트로 보낼 수 있는 부분)
    ("js", "'/login?next=' + x", []), ("js", "'/' + x", ["x"]), ("js", "`/items/${id}`", []), ("js", "`/${id}`", ["id"]), ("js", "'//' + h + '/x'", ["h"]), ("js", "'//cdn.a/' + h", []),
    ("js", "next || '/'", ["next"]), ("js", "new URL('/login', request.url)", []), ("js", "new URL(next, request.url)", ["next"]), ("js", "next.startsWith('/') ? next : '/' + next", ["next", "next"]),
    ("js", "window.location.href", []), ("js", "window.location.href.split('#')[0]", []), ("js", "window.location.href.split('next=')[1]", ["window.location.href.split('next=')[1]"]),
    ("js", "window.location.hash", ["window.location.hash"]), ("js", "location.origin + '/x/' + id", []), ("js", "req.query.host", ["req.query.host"]), ("js", "'https://' + req.headers.host + req.url", []),
    ("js", "req.nextUrl.origin + '/a'", []), ("js", "{ Location: '/a?' + x }", []), ("js", "{ Location: x }", ["x"]), ("js", "'page' + n", []), ("js", "'http' + rest", ["rest"]), ("js", "'javascript:' + x", ["x"]), ("js", "base + '/x/' + id", ["base"]),
    ("java", '"redirect:/x/" + id', []), ("java", '"redirect:/" + id', ["id"]), ("java", '"redirect:" + id', ["id"]), ("java", '"forward:/x/" + id', None), ("java", '"redirect:" + "start.do" + x', []), ("java", 'request.getContextPath() + "/login.jsp"', []),
    ("java", "request.getContextPath() + x", ["x"]), ("java", 'request.getContextPath() + "/" + x', ["x"]), ("java", "request.getContextPath() + request.getServletPath()", []),
    ("php", "'Location: /login.php?r=' . $x", []), ("php", "'Location: ' . $x", ["$x"]), ("php", '"Location: /" . $x', ["$x"]), ("php", "'Location: ' . '/' . $x", ["$x"]),
    ("php", '"location: {$to}{$x}"', ["$to", "$x"]), ("php", "'Location: http://' . $_SERVER['HTTP_HOST'] . '/x'", []), ("php", "'http://' . $_SERVER['HTTP_HOST'] . $x", ["$x"]),
    ("php", "$back ?: '/admin/'", ["$back"]), ("php", "$this->generateUrl('default', array('a' => $x))", []),
    ("python", 'url_for("a", x=y)', []), ("python", 'f"/items/{no}"', []), ("ruby", "item_path(params[:id])", []), ("ruby", '"/items/#{params[:id]}"', []), ("ruby", "params[:to]", ["params[:to]"]),
    ("go", 'fmt.Sprintf("/a/%s", x)', []), ("go", '"https://"+r.Host+"/x"', []),
]
SRC = {
    "js": {"package.json": '{"name":"js","dependencies":{"express":"4"}}', "app.js": """const express = require('express');
const app = express();
const { back, page, link } = require('./lib');
const HOME = 'https://shop.example';
app.get('/a1', (req, res) => { res.redirect('/login?next=' + encodeURIComponent(req.query.next)); });
app.get('/a2', (req, res) => { res.redirect('/login?next=' + req.query.next); });
app.get('/a3', (req, res) => { res.redirect(`/items/${req.query.id}`); });
app.get('/a4', (req, res) => { const to = '/items/' + req.query.id; res.redirect(302, to); });
app.get('/a5', (req, res) => { res.redirect('https://' + req.headers.host + req.url); });
app.get('/a6', (req, res) => { res.redirect(HOME + '/items/' + req.query.id); });
app.get('/a7', (req, res) => { res.redirect(page(req.query.id)); });
app.get('/a8', (req, res) => { let u = '/find?a=1'; u += '&q=' + req.query.q; res.redirect(u); });
app.get('/a9', (req, res) => { res.writeHead(302, { Location: '/x?y=' + req.query.y }); res.end(); });
app.get('/b9', (req, res) => { const u = '/go' + req.query.next; const v = u.substring(3); res.redirect(v); });   // BAD
app.get('/a10', (req, res) => { res.redirect(link(req.query.id)); });
app.get('/b1', (req, res) => { res.redirect(req.query.next); });                                            // BAD
app.get('/b2', (req, res) => { res.redirect('/' + req.query.next); });                                      // BAD
app.get('/b3', (req, res) => { res.redirect('https://' + req.query.host + '/x'); });                        // BAD
app.get('/b4', (req, res) => { const to = req.query.next || '/'; res.redirect(to); });                      // BAD
app.get('/b5', (req, res) => { res.redirect(back(req.query.next)); });                                      // BAD
app.get('/b6', (req, res) => { res.redirect(HOME + req.query.path); });                                     // BAD
app.get('/b7', (req, res) => { res.writeHead(302, { Location: req.query.y }); res.end(); });                // BAD
app.get('/b8', (req, res) => { const next = req.query.next; res.redirect(next.startsWith('/') ? next : '/'); });   // BAD
app.listen(3000);
""", "lib.js": """function back(to) { return to || '/'; }
function page(id) { return '/pages/' + id; }
function link(id) { return `${process.env.SITE_URL}/pages/${id}`; }
module.exports = { back, page, link };
"""},
    "py": {"requirements.txt": "flask\n", "app.py": """from flask import Flask, request, redirect, url_for
app = Flask(__name__)

@app.get("/a1")
def a1():
    return redirect("/login?next=" + request.args["next"])

@app.get("/a2")
def a2():
    return redirect(f"/items/{request.args['id']}")

@app.get("/a3/<item>")
def a3(item):
    return redirect('/items/' + item +
                    '/edit')

@app.get("/a4")
def a4():
    return redirect(url_for("item", no=request.args["no"]))

@app.get("/b1")
def b1():
    return redirect(request.args["next"])              # BAD

@app.get("/b2")
def b2():
    to = request.args.get("next", "/")
    return redirect(to)                                # BAD

@app.get("/b3")
def b3():
    to = "help" + request.args["next"]
    there = to[4:]
    return redirect(there)                             # BAD

@app.get("/a5")
def a5():
    to = "/items/" + request.args["id"]
    short = to[:40]
    return redirect(short)
"""},
    "php": {"composer.json": '{"require":{"php":"8"}}', "a1.php": "<?php\nheader('Location: /login.php?return=' . $_GET['next']);\n", "a2.php": "<?php\nheader('Location: http://' . $_SERVER['HTTP_HOST'] . '/login.php');\n",
            "a3.php": "<?php\n$to = '/items.php?id=' . $_GET['id'];\nheader(\"Location: $to\");\n",
            "wrap.php": """<?php
class Wrapped {
    private $raw;
    function __construct($raw) { $this->raw = $raw; }
    function escape() { return htmlspecialchars($this->raw); }
}
$back = new Wrapped($_GET['next']);
header('Location: ' . $back->escape()); // BAD
""",
            "b1.php": "<?php\nheader('Location: ' . $_GET['next']); // BAD\n", "b2.php": "<?php\n$to = $_GET['next'];\nheader(\"Location: $to\"); // BAD\n", "b3.php": "<?php\nheader('Location: /' . $_GET['next']); // BAD\n"},
    "java": {"pom.xml": "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
             "src/main/java/a/C.java": """package a;
import java.net.URI;
import javax.servlet.http.*;
import org.springframework.http.*;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.ModelAndView;
@Controller
public class C {
  @GetMapping("/a1") public String a1(@RequestParam String no) { return "redirect:/items/" + no; }
  @GetMapping("/a2") public void a2(HttpServletRequest request, HttpServletResponse response) throws Exception { response.sendRedirect(request.getContextPath() + "/login?next=" + request.getParameter("next")); }
  @GetMapping("/a3") public ResponseEntity<Void> a3(@RequestParam String no) { return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/items/" + no)).build(); }
  @GetMapping("/b1") public String b1(@RequestParam String url) { return "redirect:" + url; }                                             // BAD
  @GetMapping("/b2") public void b2(HttpServletRequest request, HttpServletResponse response) throws Exception { response.sendRedirect(request.getParameter("next")); }  // BAD
  @GetMapping("/b3") public ModelAndView b3(@RequestParam String url) { return new ModelAndView("redirect:" + url); }                     // BAD
  @GetMapping("/b4") public ResponseEntity<Void> b4(@RequestParam String url) { return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(url)).build(); }      // BAD
}
"""},
    "go": {"go.mod": "module g\ngo 1.21\n", "main.go": """package main
import "net/http"
func a1(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login?next="+r.URL.Query().Get("next"), 302) }
func a2(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://"+r.Host+r.URL.Path, 301) }
func b1(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Query().Get("next"), 302) } // BAD
func main() {
	http.HandleFunc("/a1", a1)
	http.HandleFunc("/a2", a2)
	http.HandleFunc("/b1", b1)
	http.ListenAndServe(":8080", nil)
}
"""},
    "rb": {"Gemfile": "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\n  get '/a1', to: 'items#a1'\n  get '/a2', to: 'items#a2'\n  get '/b1', to: 'items#b1'\nend\n",
           "app/controllers/items_controller.rb": """class ItemsController < ApplicationController
  def a1
    redirect_to "/items/#{params[:id]}"
  end

  def a2
    redirect_to item_path(params[:id])
  end

  def b1
    redirect_to params[:next] # BAD
  end
end
"""},
    "cs": {"cs.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>', "ItemsController.cs": """using Microsoft.AspNetCore.Mvc;
[Route("items")]
public class ItemsController : Controller {
    [HttpGet("a1")] public IActionResult A1(string id) { return Redirect("/items/" + id); }
    [HttpGet("a2")] public IActionResult A2(string id) { return Redirect($"/items/{id}"); }
    [HttpGet("b1")] public IActionResult B1(string next) { return Redirect(next); } // BAD
}
"""},
}


def main() -> int:
    bad = [f"{lang} {t}: {got} (맞는 답 {want})" for lang, t, want in CASES if (got := heads(t, lang, go=True)) != want]
    td = tmpdir.make("ca_goto_")
    want, lines = set(), 0
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            want.update((name, rel, i) for i, line in enumerate(text.splitlines(), 1) if line.rstrip().endswith("BAD"))
            lines += sum(any(w in line.lower() for w in ("redirect(", "redirect:", "location: ", "redirect_to", ".location(")) for line in text.splitlines())
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr or "판정을 돕는" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    got = {(c["repo"], c["file"], c["line"]) for c in json.loads((td / "o" / "candidates.json").read_text(encoding="utf-8")) if c.get("cat") == "REDIRECT"}
    bad += [f"놓침 {x}" for x in sorted(want - got)] + [f"이 사이트 안에 머무는데 잡음 {x}" for x in sorted(got - want)]
    print("\n".join(bad))
    print(f"이동할 주소: 식 {len(CASES)}개 · 표본의 이동 {lines}곳(다른 사이트로 보낼 수 있는 것 {len(want)}곳), 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
