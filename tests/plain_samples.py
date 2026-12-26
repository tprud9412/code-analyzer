"""보낸 글이 남지 않는 값 시험(plain_values_test.py)의 표본. 줄 끝의 `// RUN 이름` 은 보낸 값이 닿는 줄, `// NOT 이름` 은 닿지 않는 줄이다.

이 시험을 위해 지어낸 것이다. 고치면서 함께 늘려 온 표본이라, 여기서 다 맞는다는 것이 처음 보는 코드에서도 다 맞는다는 뜻은 아니다.
"""
SRC = {
    # 개수 · 자리 · 예 아니오만 쓴다
    "z_js": {
        "package.json": r'''{"name": "z-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());

app.post('/a', (req, res) => {
  const items = req.body.items;
  exec('x ' + items.length); // NOT a
  res.end();
});
app.post('/b', (req, res) => {
  const name = req.body.name;
  exec('x ' + Array.isArray(name)); // NOT b
  res.end();
});
app.post('/c', (req, res) => {
  const name = req.body.name;
  const has = name.includes('k');
  exec('x ' + has); // NOT c
  res.end();
});
app.post('/d', (req, res) => {
  const name = req.body.name;
  exec('x ' + name.length + ' ' + name); // RUN d
  res.end();
});
app.post('/e', (req, res) => {
  const items = req.body.items;
  exec('x ' + items.map(() => '?').join(',')); // NOT e
  res.end();
});
app.post('/f', (req, res) => {
  const name = req.body.name;
  exec('x ' + (typeof name)); // NOT f
  res.end();
});
app.post('/g', (req, res) => {
  const name = req.body.name;
  exec('x ' + name.indexOf('k')); // NOT g
  res.end();
});
app.post('/h', (req, res) => {
  const name = req.body.name;
  exec('x ' + (name === 'k' ? 'a' : 'b')); // NOT h
  res.end();
});
app.post('/i', (req, res) => {
  const name = req.body.name;
  exec('x ' + (name ? name : 'b')); // RUN i
  res.end();
});
app.listen(3000);
''',
    },
    "z_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    items = request.json["items"]
    os.system("x " + str(len(items)))  # NOT a
    return ""


@app.post("/b")
def b():
    name = request.json["name"]
    os.system("x " + str(isinstance(name, str)))  # NOT b
    return ""


@app.post("/c")
def c():
    items = request.json["items"]
    marks = ",".join(["?"] * len(items))
    os.system("x " + marks)  # NOT c
    return ""


@app.post("/d")
def d():
    items = request.json["items"]
    os.system("x " + str(len(items)) + items[0])  # RUN d
    return ""


@app.post("/e")
def e():
    items = request.json["items"]
    os.system("x " + ",".join("?" for _ in items))  # NOT e
    return ""


@app.post("/f")
def f():
    name = request.json["name"]
    os.system("x " + ("a" if name == "k" else "b"))  # NOT f
    return ""


@app.post("/g")
def g():
    name = request.json["name"]
    os.system("x " + str(name.startswith("k")))  # NOT g
    return ""


@app.post("/h")
def h():
    items = request.json["items"]
    os.system("x " + ",".join(str(i) for i in items))  # RUN h
    return ""
''',
    },
    "z_php": {
        "a.php": r'''<?php
$items = $_POST['items'];
system("x " . count($items)); // NOT a
system("x " . strlen($_POST['b'])); // NOT b
$marks = str_repeat('?, ', count($items) - 1) . '?';
system("x " . $marks); // NOT c
system("x " . count($items) . $items[0]); // RUN d
$q = implode(',', array_fill(0, count($items), '?'));
system("x " . $q); // NOT e
$has = in_array($_POST['f'], array('a', 'b'));
system("x " . $has); // NOT f
system("x " . ($_POST['g'] == 'k' ? 'a' : 'b')); // NOT g
system("x " . (isset($_POST['h']) ? $_POST['h'] : 'b')); // RUN h
$conn = mysqli_connect('localhost', 'a', 'b', 'c');
$st = mysqli_prepare($conn, "SELECT a FROM b WHERE c = ?");
mysqli_stmt_bind_param($st, "s", $_POST['i']);
system("x " . mysqli_num_rows(mysqli_stmt_get_result($st))); // NOT i
''',
    },
    "z_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/Z.java": r'''import java.util.*;
import java.util.stream.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Z {
    @PostMapping("/a") public void a(@RequestBody List<String> items) throws Exception { Runtime.getRuntime().exec("x " + items.size()); } // NOT a
    @PostMapping("/b") public void b(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + name.length()); } // NOT b
    @PostMapping("/c") public void c(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + name.contains("k")); } // NOT c
    @PostMapping("/d") public void d(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + name.length() + name); } // RUN d
    @PostMapping("/e")
    public void e(@RequestBody List<String> items) throws Exception {
        String marks = items.stream().map(x -> "?").collect(Collectors.joining(","));
        Runtime.getRuntime().exec("x " + marks); // NOT e
    }
    @PostMapping("/f")
    public void f(@RequestBody List<String> items) throws Exception {
        String marks = String.join(",", Collections.nCopies(items.size(), "?"));
        Runtime.getRuntime().exec("x " + marks); // NOT f
    }
    @PostMapping("/g") public void g(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + ("k".equals(name) ? "a" : "b")); } // NOT g
    @PostMapping("/h") public void h(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + (name == null ? "b" : name)); } // RUN h
}
''',
    },
    "z_go": {
        "go.mod": r'''module z

go 1.22
''',
        "main.go": r'''package main

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"
)

func a(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	exec.Command("sh", "-c", fmt.Sprintf("x %d", len(name))).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	exec.Command("sh", "-c", fmt.Sprintf("x %t", strings.Contains(name, "k"))).Run() // NOT b
}

func c(w http.ResponseWriter, r *http.Request) {
	items := r.URL.Query()["items"]
	marks := strings.Repeat("?,", len(items)-1) + "?"
	exec.Command("sh", "-c", "x "+marks).Run() // NOT c
}

func d(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	exec.Command("sh", "-c", fmt.Sprintf("x %d %s", len(name), name)).Run() // RUN d
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/d", d)
	http.ListenAndServe(":80", nil)
}
''',
    },
    "z_cs": {
        "z.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "ZController.cs": r'''using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("z")]
public class ZController : ControllerBase
{
    [HttpPost("a")] public void A([FromBody] List<string> items) { Process.Start("x " + items.Count); } // NOT a
    [HttpPost("b")] public void B(string name) { Process.Start("x " + name.Length); } // NOT b
    [HttpPost("c")] public void C(string name) { Process.Start("x " + name.Contains("k")); } // NOT c
    [HttpPost("d")] public void D(string name) { Process.Start("x " + name.Length + name); } // RUN d
    [HttpPost("e")] public void E([FromBody] List<string> items) { Process.Start("x " + string.Join(",", items.Select(i => "?"))); } // NOT e
    [HttpPost("f")] public void F(string name) { Process.Start("x " + (name == "k" ? "a" : "b")); } // NOT f
    [HttpPost("g")] public void G(string name) { Process.Start("x " + (name ?? "b")); } // RUN g
    [HttpPost("h")] public void H(string name) { Process.Start("x " + string.IsNullOrEmpty(name)); } // NOT h
}
''',
    },
    "z_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

post '/a' do
  system("x " + params[:items].size.to_s) # NOT a
end

post '/b' do
  system("x #{params[:name].length}") # NOT b
end

post '/c' do
  marks = params[:items].map { '?' }.join(',')
  system("x " + marks) # NOT c
end

post '/d' do
  system("x #{params[:name].length} #{params[:name]}") # RUN d
end

post '/e' do
  system("x #{params[:name].include?('k')}") # NOT e
end

post '/f' do
  system("x " + (params[:name] == 'k' ? 'a' : 'b')) # NOT f
end
''',
    },
    "z_kt": {
        "build.gradle.kts": r'''
''',
        "src/Z.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class Z {
    @PostMapping("/a") fun a(@RequestBody items: List<String>) { Runtime.getRuntime().exec("x " + items.size) } // NOT a
    @PostMapping("/b") fun b(@RequestParam name: String) { Runtime.getRuntime().exec("x ${name.length}") } // NOT b
    @PostMapping("/c") fun c(@RequestParam name: String) { Runtime.getRuntime().exec("x " + name.contains("k")) } // NOT c
    @PostMapping("/d") fun d(@RequestParam name: String) { Runtime.getRuntime().exec("x ${name.length} $name") } // RUN d
    @PostMapping("/e") fun e(@RequestBody items: List<String>) { Runtime.getRuntime().exec("x " + items.joinToString(",") { "?" }) } // NOT e
    @PostMapping("/f") fun f(@RequestParam name: String) { Runtime.getRuntime().exec("x " + if (name == "k") "a" else "b") } // NOT f
}
''',
    },
    "z_js2": {
        "package.json": r'''{"name": "z-js2", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());

app.get('/a', (req, res) => {
  exec('x ' + req.query.length); // RUN a
  res.end();
});
app.get('/b', (req, res) => {
  const q = req.query;
  exec('x ' + q.length); // RUN b
  res.end();
});
app.post('/c', (req, res) => {
  const ids = req.body.ids;
  exec('x ' + ids.map((_, i) => `$${i + 1}`).join(', ')); // NOT c
  res.end();
});
app.post('/d', (req, res) => {
  const ids = req.body.ids;
  exec('x ' + ids.map((id, i) => `${id}:${i}`).join(', ')); // RUN d
  res.end();
});
app.post('/e', (req, res) => {
  const name = req.body.name;
  exec('x ' + (name === 'k') + !name); // NOT e
  res.end();
});
app.post('/f', (req, res) => {
  const name = req.body.name;
  exec('x ' + (name !== 'k' && name)); // RUN f
  res.end();
});
app.post('/g', (req, res) => {
  const o = req.body.o;
  exec('x ' + Object.keys(o).length); // NOT g
  res.end();
});
app.post('/h', (req, res) => {
  const ids = req.body.ids;
  exec('x ' + ids.filter((x) => true).join(' ')); // RUN h
  res.end();
});
app.post('/i', (req, res) => {
  const ids = req.body.ids;
  const marks = new Array(ids.length).fill('?').join(',');
  exec('x ' + marks); // NOT i
  res.end();
});
app.post('/j', (req, res) => {
  const ids = req.body.ids;
  const marks = Array.from(ids, () => '?').join(',');
  exec('x ' + marks); // NOT j
  res.end();
});
app.post('/k', (req, res) => {
  const ids = req.body.ids;
  exec('x ' + ids.map(String).join(',')); // RUN k
  res.end();
});
app.post('/l', (req, res) => {
  const page = req.body.page;
  exec('x ' + (page - 1) * 10); // NOT l
  res.end();
});
app.post('/m', (req, res) => {
  const page = req.body.page;
  exec('x ' + (page + 1)); // RUN m
  res.end();
});
app.post('/n', (req, res) => {
  const ok = isAllowed(req.body.name);
  exec('x ' + ok); // NOT n
  res.end();
});
app.post('/o', (req, res) => {
  const file = req.body.file;
  exec('x ' + file.size); // RUN o
  res.end();
});
app.post('/p', (req, res) => {
  const name = req.body.name;
  exec('x ' + name.slice(0, name.length - 1)); // RUN p
  res.end();
});
app.post('/q', (req, res) => {
  const name = req.body.name;
  exec('x ' + name.slice(name.indexOf(':') + 1)); // RUN q
  res.end();
});
function isAllowed(n) { return n; }
app.listen(3000);
''',
    },
    "z_py2": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    name = request.json["name"]
    os.system("x " + str(name == "k") + str(not name))  # NOT a
    return ""


@app.post("/b")
def b():
    name = request.json["name"]
    os.system("x " + (name if name in ("a", "b") else "c") + name)  # RUN b
    return ""


@app.post("/c")
def c():
    items = request.json["items"]
    os.system("x " + ",".join(f"${i + 1}" for i, _ in enumerate(items)))  # NOT c
    return ""


@app.post("/d")
def d():
    items = request.json["items"]
    os.system("x " + ",".join(x for i, x in enumerate(items)))  # RUN d
    return ""


@app.post("/e")
def e():
    items = request.json["items"]
    os.system("x " + ",".join(f"${i + 1}" for i in range(len(items))))  # NOT e
    return ""


@app.post("/f")
def f():
    items = request.json["items"]
    os.system("x " + " ".join(["%s"] * len(items)))  # NOT f
    return ""


@app.post("/g")
def g():
    name = request.json["name"]
    os.system("x %s" % name.count("k"))  # NOT g
    return ""


@app.post("/h")
def h():
    name = request.json["name"]
    os.system("x " + [name] * 2)  # RUN h
    return ""


@app.post("/i")
def i():
    name = request.json["name"]
    os.system("x " + name[: len(name) - 1])  # RUN i
    return ""


@app.post("/j")
def j():
    items = request.json["items"]
    os.system("x " + " ".join("?" for a in items for b in a))  # NOT j
    return ""


@app.post("/k")
def k():
    items = request.json["items"]
    os.system("x " + " ".join(b for a in items for b in a))  # RUN k
    return ""
''',
    },
    "z_php2": {
        "a.php": r'''<?php
$ids = $_POST['ids'];
system("x " . implode(',', array_map(function ($v) { return '?'; }, $ids))); // NOT a
system("x " . implode(',', array_map(fn($v) => $v, $ids))); // RUN b
system("x " . implode(',', array_map('intval', $ids))); // NOT c
$page = $_POST['page'];
system("x " . ($page - 1) * 10); // NOT d
system("x " . ($page ?? 'b')); // RUN e
system("x " . ($page ?: 'b')); // RUN f
$ok = $page == 'a' && $page != 'b';
system("x " . $ok); // NOT g
system("x " . strpos($page, 'k')); // NOT h
system("x " . substr($page, strpos($page, 'k'))); // RUN i
$n = count($ids);
$names = '';
for ($i = 0; $i < $n; $i++) {
    $names .= ":id$i,";
}
system("x " . $names); // NOT j
foreach ($ids as $k => $id) {
    $all[] = $id;
}
system("x " . implode(' ', $all)); // RUN k
system("x " . $_POST['length']); // RUN l
system("x " . is_numeric($page)); // NOT m
''',
    },
    "z_java2": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/Z.java": r'''import java.util.*;
import java.util.stream.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Z {
    @PostMapping("/a") public void a(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + (name == null) + !name.isEmpty()); } // NOT a
    @PostMapping("/b") public void b(@RequestParam String[] ids) throws Exception { Runtime.getRuntime().exec("x " + ids.length); } // NOT b
    @PostMapping("/c")
    public void c(@RequestBody List<String> ids) throws Exception {
        String s = ids.stream().map(x -> x.trim()).collect(Collectors.joining(","));
        Runtime.getRuntime().exec("x " + s); // RUN c
    }
    @PostMapping("/d")
    public void d(@RequestBody List<String> ids) throws Exception {
        String s = IntStream.range(0, ids.size()).mapToObj(i -> "?").collect(Collectors.joining(","));
        Runtime.getRuntime().exec("x " + s); // NOT d
    }
    @PostMapping("/e")
    public void e(@RequestBody List<String> ids) throws Exception {
        StringBuilder sb = new StringBuilder("x ");
        for (int i = 0; i < ids.size(); i++) { sb.append("?,"); }
        Runtime.getRuntime().exec(sb.toString()); // NOT e
    }
    @PostMapping("/f")
    public void f(@RequestBody List<String> ids) throws Exception {
        StringBuilder sb = new StringBuilder("x ");
        for (int i = 0; i < ids.size(); i++) { sb.append(ids.get(i)); }
        Runtime.getRuntime().exec(sb.toString()); // RUN f
    }
    @PostMapping("/g") public void g(@RequestParam String name) throws Exception { Runtime.getRuntime().exec("x " + name.substring(name.indexOf(":") + 1)); } // RUN g
    @PostMapping("/h") public void h(@RequestParam String name) throws Exception { boolean ok = name.startsWith("a") && name.endsWith("b"); Runtime.getRuntime().exec("x " + ok); } // NOT h
}
''',
    },
    "z_go2": {
        "go.mod": r'''module z

go 1.22
''',
        "main.go": r'''package main

import (
	"net/http"
	"os/exec"
	"strconv"
	"strings"
)

func a(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	exec.Command("sh", "-c", "x "+strconv.FormatBool(name == "k")).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	exec.Command("sh", "-c", "x "+name[strings.Index(name, ":")+1:]).Run() // RUN b
}

func c(w http.ResponseWriter, r *http.Request) {
	ids := r.URL.Query()["ids"]
	marks := make([]string, len(ids))
	for i := range ids {
		marks[i] = "$" + strconv.Itoa(i+1)
	}
	exec.Command("sh", "-c", "x "+strings.Join(marks, ",")).Run() // NOT c
}

func d(w http.ResponseWriter, r *http.Request) {
	ids := r.URL.Query()["ids"]
	marks := make([]string, len(ids))
	for i, id := range ids {
		marks[i] = id
	}
	exec.Command("sh", "-c", "x "+strings.Join(marks, ",")).Run() // RUN d
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/d", d)
	http.ListenAndServe(":80", nil)
}
''',
    },
    "z_cs2": {
        "z.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "ZController.cs": r'''using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("z")]
public class ZController : ControllerBase
{
    [HttpPost("a")] public void A([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", ids.Select((x, i) => "@p" + i))); } // NOT a
    [HttpPost("b")] public void B([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", ids.Select(x => x))); } // RUN b
    [HttpPost("c")] public void C(string name) { Process.Start("x " + (name == "k") + !name.Any()); } // NOT c
    [HttpPost("d")] public void D(string name) { Process.Start("x " + name.Substring(name.IndexOf(":") + 1)); } // RUN d
    [HttpPost("e")] public void E([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", Enumerable.Repeat("?", ids.Count))); } // NOT e
    [HttpPost("f")] public void F([FromBody] List<string> ids) { Process.Start("x " + ids.Count(i => i == "k")); } // NOT f
}
''',
    },
    "z_rb2": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

post '/a' do
  ids = params[:ids]
  system("x " + (['?'] * ids.size).join(',')) # NOT a
end

post '/b' do
  ids = params[:ids]
  system("x " + ids.map { |i| i }.join(',')) # RUN b
end

post '/c' do
  ids = params[:ids]
  system("x " + ids.map { _1 }.join(',')) # RUN c
end

post '/d' do
  ids = params[:ids]
  system("x " + ids.map(&:to_s).join(',')) # RUN d
end

post '/e' do
  ids = params[:ids]
  system("x " + ids.each_with_index.map { |_, i| "$#{i + 1}" }.join(',')) # NOT e
end

post '/f' do
  name = params[:name]
  system("x #{name.nil?} #{name == 'k'} #{!name}") # NOT f
end

post '/g' do
  name = params[:name]
  system("x #{name || 'b'}") # RUN g
end

post '/h' do
  name = params[:name]
  system("x #{name[0, name.length - 1]}") # RUN h
end
''',
    },
    "z_kt2": {
        "build.gradle.kts": r'''
''',
        "src/Z.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class Z {
    @PostMapping("/a") fun a(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map { "?" }.joinToString(",")) } // NOT a
    @PostMapping("/b") fun b(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map { it }.joinToString(",")) } // RUN b
    @PostMapping("/c") fun c(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map { "$it" }.joinToString(",")) } // RUN c
    @PostMapping("/d") fun d(@RequestParam name: String) { Runtime.getRuntime().exec("x " + (name == "k") + name.isEmpty()) } // NOT d
    @PostMapping("/e") fun e(@RequestParam name: String?) { Runtime.getRuntime().exec("x " + (name ?: "b")) } // RUN e
    @PostMapping("/f") fun f(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + List(ids.size) { "?" }.joinToString(",")) } // NOT f
    @PostMapping("/g") fun g(@RequestParam name: String) { Runtime.getRuntime().exec("x " + name.substring(name.indexOf(":") + 1)) } // RUN g
}
''',
    },
    "ix_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    for i, x in enumerate(request.json["items"]):
        os.system(f"x {i}")  # NOT a
    return ""


@app.post("/b")
def b():
    for i, x in enumerate(request.json["items"]):
        os.system(f"x {x}")  # RUN b
    return ""


@app.post("/c")
def c():
    for i, (k, v) in enumerate(request.json["o"].items(), 1):
        os.system(f"x {i}")  # NOT c
        os.system(f"x {k}")  # RUN d
        os.system(f"x {v}")  # RUN e
    return ""


@app.post("/f")
def f():
    for pair in enumerate(request.json["items"]):
        os.system(f"x {pair[1]}")  # RUN f
    return ""


@app.post("/g")
def g():
    for i, x in zip(request.json["ids"], request.json["items"]):
        os.system(f"x {i}")  # RUN g
    return ""
''',
    },
    "ix_kt": {
        "build.gradle.kts": r'''
''',
        "src/X.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class X {
    @PostMapping("/a") fun a(@RequestBody ids: List<String>) { for ((i, x) in ids.withIndex()) { Runtime.getRuntime().exec("x " + i) } } // NOT a
    @PostMapping("/b") fun b(@RequestBody ids: List<String>) { for ((i, x) in ids.withIndex()) { Runtime.getRuntime().exec("x " + x) } } // RUN b
    @PostMapping("/c") fun c(@RequestBody ids: List<String>) { for ((_, x) in ids.withIndex()) { Runtime.getRuntime().exec("x " + x) } } // RUN c
}
''',
    },
    # 하나씩 수로 바꾼 묶음 · 참인 것만 고른 묶음
    "y_js": {
        "package.json": r'''{"name": "y-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());

app.post('/a', (req, res) => {
  const ids = req.body.ids;
  exec('x ' + ids.map((id) => Number(id)).join(',')); // NOT a
  res.end();
});
app.post('/b', (req, res) => {
  const ids = req.body.ids;
  exec('x ' + ids.map(Number).join(',')); // NOT b
  res.end();
});
app.post('/c', (req, res) => {
  exec('x ' + req.body.ids.map((id) => parseInt(id, 10)).join(',')); // NOT c
  res.end();
});
app.post('/d', (req, res) => {
  exec('x ' + req.body.ids.map((id) => id.trim()).join(',')); // RUN d
  res.end();
});
app.post('/e', (req, res) => {
  exec('x ' + req.body.ids.map((o) => `${o.id}`).join(',')); // RUN e
  res.end();
});
app.post('/f', (req, res) => {
  exec('x ' + req.body.ids.map((id) => { const s = id.trim(); return s; }).join(',')); // RUN f
  res.end();
});
app.post('/g', (req, res) => {
  exec('x ' + req.body.ids.map(quote).join(',')); // RUN g
  res.end();
});
app.post('/h', (req, res) => {
  exec('x ' + req.body.ids.map(fixed).join(',')); // NOT h
  res.end();
});
app.post('/i', (req, res) => {
  exec('x ' + req.body.ids.reduce((all, id) => all + ' ' + id, '')); // RUN i
  res.end();
});
app.post('/j', (req, res) => {
  exec('x ' + req.body.ids.map(({ id }) => id).join(',')); // RUN j
  res.end();
});
app.post('/k', (req, res) => {
  const ids = req.body.ids;
  const list = ids.map((id) => Number(id));
  exec('x ' + list.join(',')); // NOT k
  res.end();
});
app.post('/l', (req, res) => {
  const ids = req.body.ids;
  const list = ids.map((id) => id + '');
  exec('x ' + list.join(',')); // RUN l
  res.end();
});
app.post('/m', (req, res) => {
  exec('x ' + req.body.ids.map((id) => Number(id) + ':' + id).join(',')); // RUN m
  res.end();
});
app.post('/n', (req, res) => {
  const names = ['a', 'b'];
  exec('x ' + names.filter((n) => req.body.ids.includes(n)).join(',')); // NOT n
  res.end();
});
app.post('/o', (req, res) => {
  exec('x ' + req.body.ids.filter((n) => n !== 'k').join(',')); // RUN o
  res.end();
});
function quote(x) { return "'" + x + "'"; }
function fixed(x) { return '?'; }
app.listen(3000);
''',
    },
    "y_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    ids = request.json["ids"]
    os.system("x " + ",".join(str(int(i)) for i in ids))  # NOT a
    return ""


@app.post("/b")
def b():
    ids = request.json["ids"]
    os.system("x " + ",".join(map(str, map(int, ids))))  # NOT b
    return ""


@app.post("/c")
def c():
    ids = request.json["ids"]
    os.system("x " + ",".join(i.strip() for i in ids if i))  # RUN c
    return ""


@app.post("/d")
def d():
    ids = request.json["ids"]
    nums = [int(i) for i in ids]
    os.system("x " + ",".join(str(n) for n in nums))  # NOT d
    return ""


@app.post("/e")
def e():
    ids = request.json["ids"]
    vals = [i.strip() for i in ids]
    os.system("x " + ",".join(vals))  # RUN e
    return ""


@app.post("/f")
def f():
    ids = request.json["ids"]
    os.system("x " + ",".join(n for n in ("a", "b") if n in ids))  # NOT f
    return ""


@app.post("/g")
def g():
    rows = request.json["rows"]
    os.system("x " + ",".join(r["id"] for r in rows))  # RUN g
    return ""


@app.post("/h")
def h():
    data = request.json
    os.system("x " + ",".join(f"{k}={int(v)}" for k, v in data.items()))  # RUN h
    return ""


@app.post("/i")
def i():
    ids = request.json["ids"]
    os.system("x " + ",".join(map(lambda x: x.strip(), ids)))  # RUN i
    return ""


@app.post("/j")
def j():
    ids = request.json["ids"]
    os.system("x " + ",".join(map(lambda x: "?", ids)))  # NOT j
    return ""


@app.post("/k")
def k():
    ids = request.json["ids"]
    os.system("x " + ",".join(filter(None, ids)) + "")  # RUN k
    return ""
''',
    },
    "y_php": {
        "a.php": r'''<?php
$ids = $_POST['ids'];
system("x " . implode(',', array_map(fn($v) => (int) $v, $ids))); // NOT a
system("x " . implode(',', array_map(function ($v) { return intval($v); }, $_POST['ids']))); // NOT b
system("x " . implode(',', array_map('escapeshellarg', $_POST['ids']))); // NOT c
system("x " . implode(',', array_map('trim', $_POST['ids']))); // RUN d
system("x " . implode(',', array_map(fn($v) => trim($v), $_POST['ids']))); // RUN e
$list = array_map('intval', $ids);
system("x " . implode(',', $list)); // NOT f
$list2 = array_map(function ($v) { return trim($v); }, $ids);
system("x " . implode(',', $list2)); // RUN g
$bad = array_filter($ids, function ($v) { return $v != 'k'; });
system("x " . implode(',', $bad)); // RUN h
''',
    },
    "y_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/Z.java": r'''import java.util.*;
import java.util.stream.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Z {
    @PostMapping("/a") public void a(@RequestBody List<String> ids) throws Exception { Runtime.getRuntime().exec("x " + ids.stream().map(x -> String.valueOf(Integer.parseInt(x))).collect(Collectors.joining(","))); } // NOT a
    @PostMapping("/b") public void b(@RequestBody List<String> ids) throws Exception { Runtime.getRuntime().exec("x " + ids.stream().map(Integer::parseInt).map(String::valueOf).collect(Collectors.joining(","))); } // NOT b
    @PostMapping("/c") public void c(@RequestBody List<String> ids) throws Exception { Runtime.getRuntime().exec("x " + ids.stream().map(x -> x.trim()).collect(Collectors.joining(","))); } // RUN c
    @PostMapping("/d") public void d(@RequestBody List<String> ids) throws Exception { Runtime.getRuntime().exec("x " + ids.stream().map(String::trim).collect(Collectors.joining(","))); } // RUN d
    @PostMapping("/e") public void e(@RequestBody List<String> ids) throws Exception { Runtime.getRuntime().exec("x " + ids.stream().filter(x -> !x.isEmpty()).collect(Collectors.joining(","))); } // RUN e
    @PostMapping("/f")
    public void f(@RequestBody List<String> ids) throws Exception {
        String s = ids.stream().map(x -> { String t = x.trim(); return t; }).collect(Collectors.joining(","));
        Runtime.getRuntime().exec("x " + s); // RUN f
    }
    @PostMapping("/g")
    public void g(@RequestBody List<String> ids) throws Exception {
        List<String> names = Arrays.asList("a", "b");
        String s = names.stream().filter(n -> ids.contains(n)).collect(Collectors.joining(","));
        Runtime.getRuntime().exec("x " + s); // NOT g
    }
}
''',
    },
    "y_cs": {
        "z.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "ZController.cs": r'''using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("z")]
public class ZController : ControllerBase
{
    [HttpPost("a")] public void A([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", ids.Select(x => int.Parse(x)))); } // NOT a
    [HttpPost("b")] public void B([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", ids.Select(int.Parse))); } // NOT b
    [HttpPost("c")] public void C([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", ids.Select(x => x.Trim()))); } // RUN c
    [HttpPost("d")] public void D([FromBody] List<string> ids) { Process.Start("x " + string.Join(",", ids.Where(x => x != ""))); } // RUN d
    [HttpPost("e")] public void E([FromBody] List<string> ids) { var names = new[] { "a", "b" }; Process.Start("x " + string.Join(",", names.Where(n => ids.Contains(n)))); } // NOT e
}
''',
    },
    "y_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

post '/a' do
  system("x " + params[:ids].map { |i| i.to_i }.join(',')) # NOT a
end

post '/b' do
  system("x " + params[:ids].map(&:to_i).join(',')) # NOT b
end

post '/c' do
  system("x " + params[:ids].map { |i| i.strip }.join(',')) # RUN c
end

post '/d' do
  system("x " + params[:ids].map(&:strip).join(',')) # RUN d
end

post '/e' do
  system("x " + params[:ids].select { |i| i != 'k' }.join(',')) # RUN e
end

post '/f' do
  system("x " + %w[a b].select { |n| params[:ids].include?(n) }.join(',')) # NOT f
end

post '/g' do
  system("x " + params[:ids].map { it.strip }.join(',')) # RUN g
end

post '/h' do
  system("x " + params[:ids].map.with_index { |x, i| "#{x}#{i}" }.join(',')) # RUN h
end
''',
    },
    "y_kt": {
        "build.gradle.kts": r'''
''',
        "src/Z.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class Z {
    @PostMapping("/a") fun a(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map { it.toInt() }.joinToString(",")) } // NOT a
    @PostMapping("/b") fun b(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map(String::toInt).joinToString(",")) } // NOT b
    @PostMapping("/c") fun c(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map { it.trim() }.joinToString(",")) } // RUN c
    @PostMapping("/d") fun d(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.joinToString(",") { x -> x.trim() }) } // RUN d
    @PostMapping("/e") fun e(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.filter { it != "" }.joinToString(",")) } // RUN e
    @PostMapping("/f") fun f(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + listOf("a", "b").filter { ids.contains(it) }.joinToString(",")) } // NOT f
    @PostMapping("/g") fun g(@RequestBody ids: List<String>) { Runtime.getRuntime().exec("x " + ids.map { x -> val t = x.trim(); t }.joinToString(",")) } // RUN g
}
''',
    },
    # 수 · 날짜 · 해시 · 부호로 바꾸기
    "n_js": {
        "package.json": r'''{"name": "n-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/a', (req, res) => {
  const q = req.query.q;
  exec('x ' + Number(q)); // NOT a
  res.end();
});
app.get('/b', (req, res) => {
  const q = req.query.q;
  exec('x ' + parseInt(q, 10)); // NOT b
  res.end();
});
app.get('/c', (req, res) => {
  const q = req.query.q;
  exec('x ' + +q); // NOT c
  res.end();
});
app.get('/d', (req, res) => {
  const q = req.query.q;
  exec('x ' + ~~q); // NOT d
  res.end();
});
app.get('/e', (req, res) => {
  const q = req.query.q;
  exec('x ' + (q | 0)); // NOT e
  res.end();
});
app.get('/f', (req, res) => {
  const q = req.query.q;
  exec('x ' + Number.parseInt(q)); // NOT f
  res.end();
});
app.get('/g', (req, res) => {
  const q = req.query.q;
  exec('x ' + Math.floor(q)); // NOT g
  res.end();
});
app.get('/h', (req, res) => {
  const q = req.query.q;
  exec('x ' + BigInt(q)); // NOT h
  res.end();
});
app.get('/i', (req, res) => {
  const q = req.query.q;
  exec('x ' + Boolean(q)); // NOT i
  res.end();
});
app.get('/j', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.toString()); // RUN j
  res.end();
});
app.get('/k', (req, res) => {
  const q = req.query.q;
  exec('x ' + String(q)); // RUN k
  res.end();
});
app.get('/l', (req, res) => {
  const q = req.query.q;
  exec('x ' + new Date(q).getTime()); // NOT l
  res.end();
});
app.get('/m', (req, res) => {
  const q = req.query.q;
  exec('x ' + (q * 1)); // NOT m
  res.end();
});
app.get('/n', (req, res) => {
  const q = req.query.q;
  exec('x ' + Date.parse(q)); // NOT n
  res.end();
});
app.get('/o', (req, res) => {
  const q = req.query.q;
  exec('x ' + Math.max(1, Number(q))); // NOT o
  res.end();
});
app.get('/p', (req, res) => {
  const q = req.query.q;
  exec('x ' + Math.min(q, 10)); // NOT p
  res.end();
});
''',
    },
    "n_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
import uuid
from decimal import Decimal
from flask import Flask, request

app = Flask(__name__)


@app.get('/a')
def a():
    q = request.args['q']
    os.system('x ' + str(int(q)))  # NOT a
    return ''


@app.get('/b')
def b():
    q = request.args['q']
    os.system('x ' + str(float(q)))  # NOT b
    return ''


@app.get('/c')
def c():
    q = request.args['q']
    os.system('x ' + str(Decimal(q)))  # NOT c
    return ''


@app.get('/d')
def d():
    q = request.args['q']
    os.system('x ' + str(uuid.UUID(q)))  # NOT d
    return ''


@app.get('/e')
def e():
    q = request.args['q']
    os.system('x ' + str(bool(q)))  # NOT e
    return ''


@app.get('/f')
def f():
    q = request.args['q']
    os.system('x ' + str(str(q)))  # RUN f
    return ''


@app.get('/g')
def g():
    q = request.args['q']
    os.system('x ' + str(round(float(q), 2)))  # NOT g
    return ''


@app.get('/h')
def h():
    q = request.args['q']
    os.system('x ' + str(max(1, int(q))))  # NOT h
    return ''


@app.get('/i')
def i():
    q = request.args['q']
    os.system('x ' + str(q.strip()))  # RUN i
    return ''


@app.get('/j')
def j():
    q = request.args['q']
    os.system('x ' + str(abs(int(q))))  # NOT j
    return ''


@app.get('/k')
def k():
    q = request.args['q']
    os.system('x ' + str(len(q)))  # NOT k
    return ''
''',
    },
    "n_php": {
        "a.php": r'''<?php
$q = $_GET['q'];
system('x ' . (int) $q); // NOT a
system('x ' . intval($q)); // NOT b
system('x ' . floatval($q)); // NOT c
system('x ' . (float) $q); // NOT d
system('x ' . abs($q)); // NOT e
system('x ' . round($q)); // NOT f
system('x ' . floor($q)); // NOT g
system('x ' . ceil($q)); // NOT h
system('x ' . ($q + 0)); // NOT i
system('x ' . ($q * 1)); // NOT j
system('x ' . max(1, (int) $q)); // NOT k
system('x ' . strval($q)); // RUN l
system('x ' . number_format($q)); // NOT m
system('x ' . strtotime($q)); // NOT n
system('x ' . trim($q)); // RUN o
system('x ' . date('Y-m-d', strtotime($q))); // NOT p
system('x ' . hexdec($q)); // NOT r
system('x ' . bin2hex($q)); // NOT s
''',
    },
    "n_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/N.java": r'''import java.math.*;
import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class N {
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Integer.parseInt(q)); } // NOT a
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Integer.valueOf(q)); } // NOT b
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Long.parseLong(q)); } // NOT c
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + new BigDecimal(q)); } // NOT d
    @GetMapping("/e") public void e(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + UUID.fromString(q)); } // NOT e
    @GetMapping("/f") public void f(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + String.valueOf(q)); } // RUN f
    @GetMapping("/g") public void g(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Math.max(1, Integer.parseInt(q))); } // NOT g
    @GetMapping("/h") public void h(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + q.toString()); } // RUN h
    @GetMapping("/i") public void i(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + new BigInteger(q)); } // NOT i
    @GetMapping("/j") public void j(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Long.valueOf(q).intValue()); } // NOT j
    @GetMapping("/k") public void k(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Boolean.parseBoolean(q)); } // NOT k
    @GetMapping("/l") public void l(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + java.time.LocalDate.parse(q)); } // NOT l
    @GetMapping("/m") public void m(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + LocalDate.parse(q)); } // NOT m
}
''',
    },
    "n_kt": {
        "build.gradle.kts": r'''
''',
        "src/N.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class N {
    @GetMapping("/a") fun a(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toInt()) } // NOT a
    @GetMapping("/b") fun b(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toLong()) } // NOT b
    @GetMapping("/c") fun c(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toIntOrNull()) } // NOT c
    @GetMapping("/d") fun d(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toDouble()) } // NOT d
    @GetMapping("/e") fun e(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toBoolean()) } // NOT e
    @GetMapping("/f") fun f(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toString()) } // RUN f
    @GetMapping("/g") fun g(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.toBigDecimal()) } // NOT g
    @GetMapping("/h") fun h(@RequestParam q: String) { Runtime.getRuntime().exec("x " + UUID.fromString(q)) } // NOT h
    @GetMapping("/i") fun i(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.trim()) } // RUN i
    @GetMapping("/j") fun j(@RequestParam q: String) { Runtime.getRuntime().exec("x " + Integer.parseInt(q)) } // NOT j
    @GetMapping("/k") fun k(@RequestParam q: String) { Runtime.getRuntime().exec("x " + (q.toIntOrNull() ?: 1)) } // NOT k
    @GetMapping("/l") fun l(@RequestParam q: String) { Runtime.getRuntime().exec("x " + maxOf(1, q.toInt())) } // NOT l
}
''',
    },
    "n_cs": {
        "n.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "NController.cs": r'''using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("n")]
public class NController : ControllerBase
{
    [HttpGet("a")] public void A(string q) { Process.Start("x " + int.Parse(q)); } // NOT a
    [HttpGet("b")] public void B(string q) { Process.Start("x " + Convert.ToInt32(q)); } // NOT b
    [HttpGet("c")] public void C(string q) { Process.Start("x " + Convert.ToInt64(q)); } // NOT c
    [HttpGet("d")] public void D(string q) { Process.Start("x " + Guid.Parse(q)); } // NOT d
    [HttpGet("e")] public void E(string q) { Process.Start("x " + decimal.Parse(q)); } // NOT e
    [HttpGet("f")] public void F(string q) { Process.Start("x " + q.ToString()); } // RUN f
    [HttpGet("g")] public void G(string q) { Process.Start("x " + Convert.ToString(q)); } // RUN g
    [HttpGet("h")] public void H(string q) { Process.Start("x " + Math.Max(1, int.Parse(q))); } // NOT h
    [HttpGet("i")] public void I(string q) { Process.Start("x " + new Guid(q)); } // NOT i
    [HttpGet("j")] public void J(string q) { Process.Start("x " + Convert.ToBoolean(q)); } // NOT j
    [HttpGet("k")] public void K(string q) { Process.Start("x " + DateTime.Parse(q)); } // NOT k
    [HttpGet("l")] public void L(string q) { Process.Start("x " + bool.Parse(q)); } // NOT l
    [HttpGet("m")] public void M(string q) { Process.Start("x " + short.Parse(q)); } // NOT m
    [HttpGet("n")] public void N(string q) { int.TryParse(q, out var n); Process.Start("x " + n); } // NOT n
}
''',
    },
    "n_go": {
        "go.mod": r'''module n

go 1.22
''',
        "main.go": r'''package main

import (
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
)

func a(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	n, _ := strconv.Atoi(q)
	exec.Command("sh", "-c", fmt.Sprintf("x %d", n)).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	n, _ := strconv.ParseInt(q, 10, 64)
	exec.Command("sh", "-c", "x " + strconv.FormatInt(n, 10)).Run() // NOT b
}

func c(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	n, err := strconv.ParseFloat(q, 64)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprint("x ", n)).Run() // NOT c
}

func d(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x " + strings.TrimSpace(q)).Run() // RUN d
}

func e(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	n, _ := strconv.ParseBool(q)
	exec.Command("sh", "-c", fmt.Sprint("x ", n)).Run() // NOT e
}

func f(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	id, _ := uuid.Parse(q)
	exec.Command("sh", "-c", "x " + id.String()).Run() // NOT f
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/d", d)
	http.HandleFunc("/e", e)
	http.HandleFunc("/f", f)
	http.ListenAndServe(":80", nil)
}
''',
    },
    "n_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

get '/a' do
  q = params[:q]
  system("x " + q.to_i.to_s) # NOT a
end

get '/b' do
  q = params[:q]
  system("x " + Integer(q).to_s) # NOT b
end

get '/c' do
  q = params[:q]
  system("x " + q.to_f.to_s) # NOT c
end

get '/d' do
  q = params[:q]
  system("x " + q.to_s) # RUN d
end

get '/e' do
  q = params[:q]
  system("x " + q.strip) # RUN e
end

get '/f' do
  q = params[:q]
  system("x " + Float(q).to_s) # NOT f
end

get '/g' do
  q = params[:q]
  system("x " + [q.to_i, 1].max.to_s) # NOT g
end

get '/h' do
  q = params[:q]
  system("x " + q.to_sym.to_s) # RUN h
end

get '/i' do
  q = params[:q]
  system("x " + BigDecimal(q).to_s) # NOT i
end

get '/j' do
  q = params[:q]
  system("x " + q.hex.to_s) # NOT j
end

get '/k' do
  q = params[:q]
  system("x " + Date.parse(q).to_s) # NOT k
end
''',
    },
    "h_js": {
        "package.json": r'''{"name": "h-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const crypto = require('crypto');
const { exec } = require('child_process');
const app = express();
app.get('/a', (req, res) => {
  const q = req.query.q;
  exec('x ' + crypto.createHash('md5').update(q).digest('hex')); // NOT a
  res.end();
});
app.get('/b', (req, res) => {
  const q = req.query.q;
  exec('x ' + crypto.createHmac('sha256', KEY).update(q).digest('hex')); // NOT b
  res.end();
});
app.get('/c', (req, res) => {
  const q = req.query.q;
  exec('x ' + Buffer.from(q).toString('hex')); // NOT c
  res.end();
});
app.get('/d', (req, res) => {
  const q = req.query.q;
  exec('x ' + Buffer.from(q, 'base64').toString()); // RUN d
  res.end();
});
app.get('/e', (req, res) => {
  const q = req.query.q;
  exec('x ' + Buffer.from(q).toString('base64')); // NOT e
  res.end();
});
app.get('/f', (req, res) => {
  const q = req.query.q;
  exec('x ' + btoa(q)); // NOT f
  res.end();
});
app.get('/g', (req, res) => {
  const q = req.query.q;
  exec('x ' + atob(q)); // RUN g
  res.end();
});
app.get('/h', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[^a-z0-9]/gi, '')); // NOT h
  res.end();
});
app.get('/i', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/x/g, '')); // RUN i
  res.end();
});
''',
    },
    "h_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import base64
import datetime
import hashlib
import hmac
import os
import re
from flask import Flask, request

app = Flask(__name__)


@app.get('/a')
def a():
    q = request.args['q']
    os.system('x ' + hashlib.md5(q.encode()).hexdigest())  # NOT a
    return ''


@app.get('/b')
def b():
    q = request.args['q']
    os.system('x ' + hashlib.sha256(q.encode()).hexdigest())  # NOT b
    return ''


@app.get('/c')
def c():
    q = request.args['q']
    os.system('x ' + hmac.new(KEY, q.encode(), 'sha256').hexdigest())  # NOT c
    return ''


@app.get('/d')
def d():
    q = request.args['q']
    os.system('x ' + base64.b64encode(q.encode()).decode())  # NOT d
    return ''


@app.get('/e')
def e():
    q = request.args['q']
    os.system('x ' + base64.b64decode(q).decode())  # RUN e
    return ''


@app.get('/f')
def f():
    q = request.args['q']
    os.system('x ' + q.encode().hex())  # NOT f
    return ''


@app.get('/g')
def g():
    q = request.args['q']
    os.system('x ' + datetime.datetime.strptime(q, '%Y-%m-%d').isoformat())  # NOT g
    return ''


@app.get('/h')
def h():
    q = request.args['q']
    os.system('x ' + datetime.date.fromisoformat(q).isoformat())  # NOT h
    return ''


@app.get('/i')
def i():
    q = request.args['q']
    os.system('x ' + re.sub(r'[^a-z0-9]', '', q))  # NOT i
    return ''


@app.get('/j')
def j():
    q = request.args['q']
    os.system('x ' + re.sub(r'x', '', q))  # RUN j
    return ''


@app.get('/k')
def k():
    q = request.args['q']
    os.system('x ' + hex(int(q)))  # NOT k
    return ''
''',
    },
    "h_php": {
        "b.php": r'''<?php
$q = $_GET['q'];
system('x ' . base64_decode($q)); // RUN f
''',
        "a.php": r'''<?php
$q = $_GET['q'];
system('x ' . md5($q)); // NOT a
system('x ' . sha1($q)); // NOT b
system('x ' . hash('sha256', $q)); // NOT c
system('x ' . crc32($q)); // NOT d
system('x ' . base64_encode($q)); // NOT e
system('x ' . hash_hmac('sha256', $q, $key)); // NOT g
system('x ' . preg_replace('/[^a-z0-9]/i', '', $q)); // NOT h
system('x ' . preg_replace('/x/', '', $q)); // RUN i
system('x ' . date($q)); // RUN j
system('x ' . substr(md5($q), 0, 8)); // NOT k
''',
    },
    "h_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/H.java": r'''import java.util.*;
import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.web.bind.annotation.*;

@RestController
public class H {
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + DigestUtils.md5Hex(q)); } // NOT a
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + DigestUtils.sha256Hex(q)); } // NOT b
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Base64.getEncoder().encodeToString(q.getBytes())); } // NOT c
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + new String(Base64.getDecoder().decode(q))); } // RUN d
    @GetMapping("/e") public void e(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + q.hashCode()); } // NOT e
    @GetMapping("/f") public void f(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + q.replaceAll("[^a-z0-9]", "")); } // NOT f
    @GetMapping("/g") public void g(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + q.replaceAll("x", "")); } // RUN g
    @GetMapping("/h") public void h(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Hashing.sha256().hashString(q, UTF_8).toString()); } // NOT h
    @GetMapping("/i") public void i(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Hex.encodeHexString(q.getBytes())); } // NOT i
    @GetMapping("/j") public void j(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + DigestUtils.md5DigestAsHex(q.getBytes())); } // NOT j
}
''',
    },
    "h_cs": {
        "h.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "HController.cs": r'''using System;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("h")]
public class HController : ControllerBase
{
    [HttpGet("a")] public void A(string q) { Process.Start("x " + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(q)))); } // NOT a
    [HttpGet("b")] public void B(string q) { Process.Start("x " + BitConverter.ToString(MD5.HashData(Encoding.UTF8.GetBytes(q)))); } // NOT b
    [HttpGet("c")] public void C(string q) { Process.Start("x " + Convert.ToBase64String(Encoding.UTF8.GetBytes(q))); } // NOT c
    [HttpGet("d")] public void D(string q) { Process.Start("x " + Encoding.UTF8.GetString(Convert.FromBase64String(q))); } // RUN d
    [HttpGet("e")] public void E(string q) { Process.Start("x " + q.GetHashCode()); } // NOT e
    [HttpGet("f")] public void F(string q) { Process.Start("x " + Regex.Replace(q, "[^a-z0-9]", "")); } // NOT f
    [HttpGet("g")] public void G(string q) { Process.Start("x " + Regex.Replace(q, "x", "")); } // RUN g
}
''',
    },
    "h_go": {
        "go.mod": r'''module h

go 1.22
''',
        "main.go": r'''package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
)

var bad = regexp.MustCompile(`[^a-z0-9]`)

func a(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %x", md5.Sum([]byte(q)))).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	h := sha256.Sum256([]byte(q))
	exec.Command("sh", "-c", "x " + hex.EncodeToString(h[:])).Run() // NOT b
}

func c(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x " + base64.StdEncoding.EncodeToString([]byte(q))).Run() // NOT c
}

func d(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	b, _ := base64.StdEncoding.DecodeString(q)
	exec.Command("sh", "-c", "x " + string(b)).Run() // RUN d
}

func e(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x " + bad.ReplaceAllString(q, "")).Run() // NOT e
}

func f(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	h := md5.New()
	h.Write([]byte(q))
	exec.Command("sh", "-c", "x " + hex.EncodeToString(h.Sum(nil))).Run() // NOT f
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/d", d)
	http.HandleFunc("/e", e)
	http.HandleFunc("/f", f)
	http.ListenAndServe(":80", nil)
}
''',
    },
    "h_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'
require 'digest'
require 'base64'

get '/a' do
  q = params[:q]
  system("x " + Digest::MD5.hexdigest(q)) # NOT a
end

get '/b' do
  q = params[:q]
  system("x " + Digest::SHA256.hexdigest(q)) # NOT b
end

get '/c' do
  q = params[:q]
  system("x " + Base64.strict_encode64(q)) # NOT c
end

get '/d' do
  q = params[:q]
  system("x " + Base64.decode64(q)) # RUN d
end

get '/e' do
  q = params[:q]
  system("x " + OpenSSL::HMAC.hexdigest('SHA256', KEY, q)) # NOT e
end

get '/f' do
  q = params[:q]
  system("x " + q.gsub(/[^a-z0-9]/, '')) # NOT f
end

get '/g' do
  q = params[:q]
  system("x " + q.gsub(/x/, '')) # RUN g
end
''',
    },
    # 위험한 글자를 걸러 낸 글
    "f_js": {
        "package.json": r'''{"name": "f-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const fs = require('fs');
const { exec } = require('child_process');
const app = express();
const BAD = /[^a-z0-9]/gi;
const ONCE = /[^a-z0-9]/i;
const OK = 'abcdefghijklmnopqrstuvwxyz_-';
app.get('/a', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(BAD, '')); // NOT a
  res.end();
});
app.get('/b', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(ONCE, '')); // RUN b
  res.end();
});
app.get('/c', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[^\w-]+/g, '_')); // NOT c
  res.end();
});
app.get('/d', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[^\w-]/, '_')); // RUN d
  res.end();
});
app.get('/e', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[;&|]/g, '')); // RUN e
  res.end();
});
app.get('/f', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace('[^a-z]', '')); // RUN f
  res.end();
});
app.get('/g', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[^\w]/g, '\\$&')); // RUN g
  res.end();
});
app.get('/h', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(new RegExp('[^a-z]', 'g'), '')); // NOT h
  res.end();
});
app.get('/i', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[^\w ]/g, '')); // RUN i
  res.end();
});
app.get('/j', (req, res) => {
  const q = req.query.q;
  fs.readFileSync('/d/' + q.replace(/[^\w ]/g, '')); // NOT j
  res.end();
});
app.get('/k', (req, res) => {
  const q = req.query.q;
  fs.readFileSync('/d/' + q.replace(/\//g, '_').replace(/\\/g, '_')); // NOT k
  res.end();
});
app.get('/l', (req, res) => {
  const q = req.query.q;
  fs.readFileSync('/d/' + q.replace(/\.\.\//g, '')); // RUN l
  res.end();
});
app.get('/m', (req, res) => {
  const q = req.query.q;
  fs.readFileSync('/d/' + q.replace(/[^\w./-]/g, '')); // RUN m
  res.end();
});
app.get('/n', (req, res) => {
  const q = req.query.q;
  exec('x ' + [...q].filter((c) => /[a-z]/.test(c)).join('')); // NOT n
  res.end();
});
app.get('/o', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.split('').map((c) => (OK.includes(c) ? c : '_')).join('')); // NOT o
  res.end();
});
app.get('/p', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.split(',').filter((c) => /[a-z]/.test(c)).join(' ')); // RUN p
  res.end();
});
app.get('/r', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/x/g, (m) => m)); // RUN r
  res.end();
});
app.get('/s', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.trim().toLowerCase().replace(/[^a-z]/g, '')); // NOT s
  res.end();
});
app.get('/t', (req, res) => {
  const q = req.query.q;
  exec('x ' + q.replace(/[^a-z]/g, '').slice(0, 20)); // NOT t
  res.end();
});
app.get('/u', (req, res) => {
  const q = req.query.q;
  fs.readFileSync('/d/' + q.replaceAll('/', '_').replaceAll('\\', '_')); // NOT u
  res.end();
});
''',
    },
    "f_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
import re
import string
from flask import Flask, request

app = Flask(__name__)
BAD = re.compile(r'[^a-z0-9_-]')
OK = set(string.ascii_letters + string.digits + '-_.')
SOME = string.ascii_letters + ' ;'


@app.get('/a')
def a():
    q = request.args['q']
    os.system('x ' + BAD.sub('', q))  # NOT a
    return ''


@app.get('/b')
def b():
    q = request.args['q']
    os.system('x ' + re.sub(r'[^\w.-]', '_', q))  # NOT b
    return ''


@app.get('/c')
def c():
    q = request.args['q']
    os.system('x ' + re.sub(r'[^\w.-]', '_', q, 1))  # RUN c
    return ''


@app.get('/d')
def d():
    q = request.args['q']
    os.system('x ' + re.sub(r'[^\w\s-]', '', q))  # RUN d
    return ''


@app.get('/e')
def e():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if c.isalnum()))  # NOT e
    return ''


@app.get('/f')
def f():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if c.isalnum() or c in '-_'))  # NOT f
    return ''


@app.get('/g')
def g():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if c.isalnum() or c in ' ;'))  # RUN g
    return ''


@app.get('/h')
def h():
    q = request.args['q']
    os.system('x ' + ''.join([c if c.isalnum() else '_' for c in q]))  # NOT h
    return ''


@app.get('/i')
def i():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if c in OK))  # NOT i
    return ''


@app.get('/j')
def j():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if c in SOME))  # RUN j
    return ''


@app.get('/k')
def k():
    q = request.args['q']
    os.system('x ' + ''.join(filter(str.isalnum, q)))  # NOT k
    return ''


@app.get('/l')
def l():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if c != ';'))  # RUN l
    return ''


@app.get('/m')
def m():
    q = request.args['q']
    os.system('x ' + ''.join(c for c in q if fine(c)))  # RUN m
    return ''


@app.get('/n')
def n():
    q = request.args['q']
    open('/d/' + q.replace('/', '_').replace('\\', '_'))  # NOT n
    return ''


@app.get('/o')
def o():
    q = request.args['q']
    open('/d/' + q.replace('..', ''))  # RUN o
    return ''


@app.get('/p')
def p():
    q = request.args['q']
    open('/d/' + q.replace('/', '_', 1).replace('\\', '_'))  # RUN p
    return ''


@app.get('/r')
def r():
    q = request.args['q']
    open('/d/' + ''.join(c for c in q if c.isalnum() or c in (' ', '.', '_')).rstrip())  # NOT r
    return ''


@app.get('/s')
def s():
    q = request.args['q']
    os.system('x ' + q.translate(str.maketrans('', '', ';&|')))  # RUN s
    return ''


@app.get('/t')
def t():
    q = request.args['q']
    open('/d/' + q.translate(str.maketrans('', '', '/\\')))  # NOT t
    return ''


@app.get('/u')
def u():
    q = request.args['q']
    os.system('x ' + re.sub(r'\W+', '', q))  # NOT u
    return ''


@app.get('/v')
def v():
    q = request.args['q']
    os.system('x ' + re.sub('[^A-Za-z0-9]+', '-', q.lower()).strip('-'))  # NOT v
    return ''
''',
    },
    "f_php": {
        "a.php": r'''<?php
$q = $_GET['q'];
system('x ' . preg_replace('/[^\w-]/', '', $q)); // NOT a
system('x ' . preg_replace('/[^\w-]/', '', $q, 1)); // RUN b
system('x ' . preg_replace('~[^a-z0-9]+~i', '-', $q)); // NOT c
system('x ' . preg_replace('/[^\w\s]/', '', $q)); // RUN d
readfile('/d/' . str_replace(['/', '\\'], '', $q)); // NOT i
readfile('/d/' . str_replace('../', '', $q)); // RUN j
readfile('/d/' . preg_replace('/[^a-zA-Z0-9_\-\.]/', '', $q)); // NOT k
readfile('/d/' . strtr($q, '/\\', '__')); // NOT l
system('x ' . preg_replace(['/[^a-z]/', '/x/'], '', $q)); // NOT m
system('x ' . strtr($q, ';', '_')); // RUN n
system('x ' . preg_replace('/([^a-z])/', '\\\\$1', $q)); // RUN o
''',
    },
    "f_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/F.java": r'''import java.util.*;
import java.util.regex.*;
import java.io.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class F {
    private static final Pattern BAD = Pattern.compile("[^a-z0-9]");
    private static final String RX = "[^\\w-]";
    @GetMapping("/a") public void a(@RequestParam String q, HttpServletResponse res) throws Exception { Runtime.getRuntime().exec("x " + BAD.matcher(q).replaceAll("")); } // NOT a
    @GetMapping("/b") public void b(@RequestParam String q, HttpServletResponse res) throws Exception { Runtime.getRuntime().exec("x " + q.replaceAll(RX, "")); } // NOT b
    @GetMapping("/c") public void c(@RequestParam String q, HttpServletResponse res) throws Exception { Runtime.getRuntime().exec("x " + q.replaceAll("[^\\w\\s]", "")); } // RUN c
    @GetMapping("/d") public void d(@RequestParam String q, HttpServletResponse res) throws Exception { Runtime.getRuntime().exec("x " + q.replace("[^a-z]", "")); } // RUN d
    @GetMapping("/e") public void e(@RequestParam String q, HttpServletResponse res) throws Exception { new FileInputStream("/d/" + q.replace("/", "_").replace("\\", "_")); } // NOT e
    @GetMapping("/f") public void f(@RequestParam String q, HttpServletResponse res) throws Exception { new FileInputStream("/d/" + q.replace('/', '_').replace('\\', '_')); } // NOT f
    @GetMapping("/g") public void g(@RequestParam String q, HttpServletResponse res) throws Exception { new FileInputStream("/d/" + q.replace("../", "")); } // RUN g
    @GetMapping("/h") public void h(@RequestParam String q, HttpServletResponse res) throws Exception { Runtime.getRuntime().exec("x " + q.replaceFirst("[^a-z]", "")); } // RUN h
    @GetMapping("/i") public void i(@RequestParam String q, HttpServletResponse res) throws Exception { new FileInputStream("/d/" + q.replaceAll("[\\\\/:*?\"<>|]", "_")); } // NOT i
    @GetMapping("/k") public void k(@RequestParam String q, HttpServletResponse res) throws Exception { res.setHeader("X-A", q.replace("\r", "").replace("\n", "")); } // NOT k
    @GetMapping("/l") public void l(@RequestParam String q, HttpServletResponse res) throws Exception { res.setHeader("X-A", q.replaceAll("[\\r\\n]+", " ")); } // NOT l
    @GetMapping("/m") public void m(@RequestParam String q, HttpServletResponse res) throws Exception { res.setHeader("X-A", q.replace("\r\n", "")); } // RUN m
    @GetMapping("/j") public void j(@RequestParam String q, HttpServletResponse res) throws Exception { Runtime.getRuntime().exec("x " + q.replaceAll("([^a-z])", "\\\\$1")); } // RUN j
}
''',
    },
    "f_kt": {
        "build.gradle.kts": r'''
''',
        "src/F.kt": r'''import org.springframework.web.bind.annotation.*
import java.io.File

private val BAD = Regex("[^a-z0-9]")
private val OK = ('a'..'z') + ('0'..'9') + '-'

@RestController
class F {
    @GetMapping("/a") fun a(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.replace(BAD, "")) } // NOT a
    @GetMapping("/b") fun b(@RequestParam q: String) { Runtime.getRuntime().exec("x " + BAD.replace(q, "")) } // NOT b
    @GetMapping("/c") fun c(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.replace("[^a-z]".toRegex(), "")) } // NOT c
    @GetMapping("/d") fun d(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.replace("[^a-z]", "")) } // RUN d
    @GetMapping("/e") fun e(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filter { it.isLetterOrDigit() }) } // NOT e
    @GetMapping("/f") fun f(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filter { it.isLetterOrDigit() || it in "-_" }) } // NOT f
    @GetMapping("/g") fun g(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filter { it != ';' }) } // RUN g
    @GetMapping("/h") fun h(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filterNot { it.isWhitespace() }) } // RUN h
    @GetMapping("/i") fun i(@RequestParam q: String) { File("/d/" + q.filterNot { it == '/' || it == '\\' }).readText() } // NOT i
    @GetMapping("/j") fun j(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filter { it in OK }) } // NOT j
    @GetMapping("/k") fun k(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.map { if (it.isLetterOrDigit()) it else '_' }.joinToString("")) } // NOT k
    @GetMapping("/l") fun l(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filter(Char::isDigit)) } // NOT l
    @GetMapping("/m") fun m(@RequestParam q: String) { Runtime.getRuntime().exec("x " + q.filter { it in 'a'..'z' }) } // NOT m
}
''',
    },
    "f_cs": {
        "f.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "FController.cs": r'''using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("f")]
public class FController : ControllerBase
{
    private static readonly Regex Bad = new Regex("[^a-z0-9]", RegexOptions.Compiled);
    const string Ok = "abc-_";
    [HttpGet("a")] public void A(string q) { Process.Start("x " + Bad.Replace(q, "")); } // NOT a
    [HttpGet("b")] public void B(string q) { Process.Start("x " + Regex.Replace(q, @"[^\w-]", "")); } // NOT b
    [HttpGet("c")] public void C(string q) { Process.Start("x " + Regex.Replace(q, @"[^\w\s]", "")); } // RUN c
    [HttpGet("d")] public void D(string q) { Process.Start("x " + q.Replace("[^a-z]", "")); } // RUN d
    [HttpGet("e")] public void E(string q) { Process.Start("x " + new string(q.Where(char.IsLetterOrDigit).ToArray())); } // NOT e
    [HttpGet("f")] public void F(string q) { Process.Start("x " + new string(q.Where(c => char.IsLetterOrDigit(c) || c == '-').ToArray())); } // NOT f
    [HttpGet("g")] public void G(string q) { Process.Start("x " + string.Concat(q.Where(c => c != ';'))); } // RUN g
    [HttpGet("h")] public void H(string q) { File.ReadAllText("/d/" + q.Replace('/', '_').Replace('\\', '_')); } // NOT h
    [HttpGet("i")] public void I(string q) { File.ReadAllText("/d/" + string.Join("_", q.Split(Path.GetInvalidFileNameChars()))); } // NOT i
    [HttpGet("j")] public void J(string q) { File.ReadAllText("/d/" + q.Replace("..", "")); } // RUN j
    [HttpGet("k")] public void K(string q) { Process.Start("x " + new string(q.Select(c => char.IsLetterOrDigit(c) ? c : '_').ToArray())); } // NOT k
    [HttpGet("l")] public void L(string q) { Process.Start("x " + new string(q.Where(c => Ok.Contains(c)).ToArray())); } // NOT l
}
''',
    },
    "f_go": {
        "go.mod": r'''module f

go 1.22
''',
        "main.go": r'''package main

import (
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"unicode"
)

var bad = regexp.MustCompile(`[^a-z0-9]+`)

func a(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x "+bad.ReplaceAllString(q, "-")).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x "+regexp.MustCompile(`[^\w-]`).ReplaceAllString(q, "")).Run() // NOT b
}

func c(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x "+regexp.MustCompile(`[^\w\s]`).ReplaceAllString(q, "")).Run() // RUN c
}

func d(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x "+strings.Map(func(c rune) rune { if unicode.IsLetter(c) || c == '-' { return c }; return -1 }, q)).Run() // NOT d
}

func e(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x "+strings.Map(func(c rune) rune { if c == ';' { return -1 }; return c }, q)).Run() // RUN e
}

func f(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", "x "+strings.Map(func(c rune) rune { switch { case c >= 'a' && c <= 'z', c == '_': return c }; return '_' }, q)).Run() // NOT f
}

func g(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	os.ReadFile("/d/" + strings.ReplaceAll(strings.ReplaceAll(q, "/", "_"), "\\", "_")) // NOT g
}

func h(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	os.ReadFile("/d/" + strings.ReplaceAll(q, "../", "")) // RUN h
}

func i(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	os.ReadFile("/d/" + strings.NewReplacer("/", "_", "\\", "_").Replace(q)) // NOT i
}

func j(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	os.ReadFile("/d/" + strings.Replace(q, "/", "", 1)) // RUN j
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
	http.HandleFunc("/i", i)
	http.HandleFunc("/j", j)
	http.ListenAndServe(":80", nil)
}
''',
    },
    "f_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

BAD = /[^a-z0-9]/i

get '/a' do
  q = params[:q]
  system("x " + q.gsub(BAD, '')) # NOT a
end

get '/b' do
  q = params[:q]
  system("x " + q.gsub(/[^\w\s]/, '')) # RUN b
end

get '/c' do
  q = params[:q]
  system("x " + q.tr('^a-z', '')) # NOT c
end

get '/d' do
  q = params[:q]
  system("x " + q.delete('^a-zA-Z0-9')) # NOT d
end

get '/e' do
  q = params[:q]
  system("x " + q.delete(';')) # RUN e
end

get '/f' do
  q = params[:q]
  system("x " + q.sub(/[^a-z]/, '')) # RUN f
end

get '/g' do
  q = params[:q]
  File.read('/d/' + q.tr('/\\', '_')) # RUN g
end

get '/h' do
  q = params[:q]
  File.read('/d/' + q.gsub('/', '_').gsub('\\', '_')) # NOT h
end

get '/i' do
  q = params[:q]
  system("x " + q.gsub(/[^a-z]/) {{ |m| m }) # RUN i
end
''',
    },
    # 바꾸거나 거른 다음 필드에 담아 두었다 쓴다
    "p_js_f": {
        "package.json": r'''{"dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const crypto = require('crypto');
const app = express();

class Ja {
  constructor(q) { this.v = q; }
  go() { exec('x ' + this.v); } // RUN a
}
app.get('/a', (req, res) => { new Ja(req.query.q).go(); res.end(); });

class Jb {
  constructor(q) { this.v = parseInt(q, 10); }
  go() { exec('x ' + this.v); } // NOT b
}
app.get('/b', (req, res) => { new Jb(req.query.q).go(); res.end(); });

class Jc {
  constructor(q) { this.v = q.length; }
  go() { exec('x ' + this.v); } // NOT c
}
app.get('/c', (req, res) => { new Jc(req.query.q).go(); res.end(); });

class Jd {
  constructor(q) { this.v = crypto.createHash('md5').update(q).digest('hex'); }
  go() { exec('x ' + this.v); } // NOT d
}
app.get('/d', (req, res) => { new Jd(req.query.q).go(); res.end(); });

class Je {
  constructor(q) { this.v = q.replace(/[^a-z0-9]/gi, ''); }
  go() { exec('x ' + this.v); } // NOT e
}
app.get('/e', (req, res) => { new Je(req.query.q).go(); res.end(); });

class Jf {
  constructor(q) { this.v = q.trim(); }
  go() { exec('x ' + this.v); } // RUN f
}
app.get('/f', (req, res) => { new Jf(req.query.q).go(); res.end(); });

class Jg {
  constructor(q) { this.v = q === 'x'; }
  go() { exec('x ' + this.v); } // NOT g
}
app.get('/g', (req, res) => { new Jg(req.query.q).go(); res.end(); });
''',
    },
    "p_py_f": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import hashlib
import os
import re
from flask import Flask, request

app = Flask(__name__)


class Ja:
    def __init__(self, q):
        self.v = q

    def go(self):
        os.system('x ' + str(self.v))  # RUN a


@app.get('/a')
def r_a():
    Ja(request.args['q']).go()
    return ''


class Jb:
    def __init__(self, q):
        self.v = int(q)

    def go(self):
        os.system('x ' + str(self.v))  # NOT b


@app.get('/b')
def r_b():
    Jb(request.args['q']).go()
    return ''


class Jc:
    def __init__(self, q):
        self.v = len(q)

    def go(self):
        os.system('x ' + str(self.v))  # NOT c


@app.get('/c')
def r_c():
    Jc(request.args['q']).go()
    return ''


class Jd:
    def __init__(self, q):
        self.v = hashlib.md5(q.encode()).hexdigest()

    def go(self):
        os.system('x ' + str(self.v))  # NOT d


@app.get('/d')
def r_d():
    Jd(request.args['q']).go()
    return ''


class Je:
    def __init__(self, q):
        self.v = re.sub(r'[^a-z0-9]', '', q)

    def go(self):
        os.system('x ' + str(self.v))  # NOT e


@app.get('/e')
def r_e():
    Je(request.args['q']).go()
    return ''


class Jf:
    def __init__(self, q):
        self.v = q.strip()

    def go(self):
        os.system('x ' + str(self.v))  # RUN f


@app.get('/f')
def r_f():
    Jf(request.args['q']).go()
    return ''


class Jg:
    def __init__(self, q):
        self.v = q == 'x'

    def go(self):
        os.system('x ' + str(self.v))  # NOT g


@app.get('/g')
def r_g():
    Jg(request.args['q']).go()
    return ''
''',
    },
    "p_php_f": {
        "a.php": r'''<?php
class Ja {
  private $v;
  function __construct($q) { $this->v = $q; }
  function go() { system('x ' . $this->v); } // RUN a
}
$ja = new Ja($_GET['q']);
$ja->go();
class Jb {
  private $v;
  function __construct($q) { $this->v = (int)$q; }
  function go() { system('x ' . $this->v); } // NOT b
}
$jb = new Jb($_GET['q']);
$jb->go();
class Jc {
  private $v;
  function __construct($q) { $this->v = strlen($q); }
  function go() { system('x ' . $this->v); } // NOT c
}
$jc = new Jc($_GET['q']);
$jc->go();
class Jd {
  private $v;
  function __construct($q) { $this->v = md5($q); }
  function go() { system('x ' . $this->v); } // NOT d
}
$jd = new Jd($_GET['q']);
$jd->go();
class Je {
  private $v;
  function __construct($q) { $this->v = preg_replace('/[^a-z0-9]/', '', $q); }
  function go() { system('x ' . $this->v); } // NOT e
}
$je = new Je($_GET['q']);
$je->go();
class Jf {
  private $v;
  function __construct($q) { $this->v = trim($q); }
  function go() { system('x ' . $this->v); } // RUN f
}
$jf = new Jf($_GET['q']);
$jf->go();
class Jg {
  private $v;
  function __construct($q) { $this->v = $q === 'x'; }
  function go() { system('x ' . $this->v); } // NOT g
}
$jg = new Jg($_GET['q']);
$jg->go();
''',
    },
    "p_java_f": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/C.java": r'''import org.apache.commons.codec.digest.DigestUtils;
import org.springframework.web.bind.annotation.*;

@RestController
public class C {
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception { new Ja(q).go(); }
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception { new Jb(q).go(); }
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception { new Jc(q).go(); }
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { new Jd(q).go(); }
    @GetMapping("/e") public void e(@RequestParam String q) throws Exception { new Je(q).go(); }
    @GetMapping("/f") public void f(@RequestParam String q) throws Exception { new Jf(q).go(); }
    @GetMapping("/g") public void g(@RequestParam String q) throws Exception { new Jg(q).go(); }
}

class Ja {
    private final String v;
    Ja(String q) { this.v = q; }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // RUN a
}

class Jb {
    private final int v;
    Jb(String q) { this.v = Integer.parseInt(q); }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // NOT b
}

class Jc {
    private final int v;
    Jc(String q) { this.v = q.length(); }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // NOT c
}

class Jd {
    private final String v;
    Jd(String q) { this.v = DigestUtils.md5Hex(q); }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // NOT d
}

class Je {
    private final String v;
    Je(String q) { this.v = q.replaceAll("[^a-z0-9]", ""); }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // NOT e
}

class Jf {
    private final String v;
    Jf(String q) { this.v = q.trim(); }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // RUN f
}

class Jg {
    private final boolean v;
    Jg(String q) { this.v = q.equals("x"); }
    void go() throws Exception { Runtime.getRuntime().exec("x " + v); } // NOT g
}
''',
    },
    "p_cs_f": {
        "p.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "CController.cs": r'''using System;
using System.Diagnostics;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("c")]
public class CController : ControllerBase
{
    [HttpGet("a")] public void A(string q) { new Ja(q).Go(); }
    [HttpGet("b")] public void B(string q) { new Jb(q).Go(); }
    [HttpGet("c")] public void C(string q) { new Jc(q).Go(); }
    [HttpGet("d")] public void D(string q) { new Jd(q).Go(); }
    [HttpGet("e")] public void E(string q) { new Je(q).Go(); }
    [HttpGet("f")] public void F(string q) { new Jf(q).Go(); }
    [HttpGet("g")] public void G(string q) { new Jg(q).Go(); }
}

public class Ja
{
    private readonly string v;
    public Ja(string q) { this.v = q; }
    public void Go() { Process.Start("x " + this.v); } // RUN a
}

public class Jb
{
    private readonly int v;
    public Jb(string q) { this.v = int.Parse(q); }
    public void Go() { Process.Start("x " + this.v); } // NOT b
}

public class Jc
{
    private readonly int v;
    public Jc(string q) { this.v = q.Length; }
    public void Go() { Process.Start("x " + this.v); } // NOT c
}

public class Jd
{
    private readonly string v;
    public Jd(string q) { this.v = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(q))); }
    public void Go() { Process.Start("x " + this.v); } // NOT d
}

public class Je
{
    private readonly string v;
    public Je(string q) { this.v = Regex.Replace(q, "[^a-z0-9]", ""); }
    public void Go() { Process.Start("x " + this.v); } // NOT e
}

public class Jf
{
    private readonly string v;
    public Jf(string q) { this.v = q.Trim(); }
    public void Go() { Process.Start("x " + this.v); } // RUN f
}

public class Jg
{
    private readonly bool v;
    public Jg(string q) { this.v = q == "x"; }
    public void Go() { Process.Start("x " + this.v); } // NOT g
}
''',
    },
    "p_go_f": {
        "go.mod": r'''module x
''',
        "main.go": r'''package main

import (
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
)

type Ja struct{ v string }

func (j *Ja) run() {
	exec.Command("sh", "-c", fmt.Sprint("x ", j.v)).Run() // RUN a
}

func a(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	j := &Ja{v: q}
	j.run()
}

type Jb struct{ v int }

func (j *Jb) run() {
	exec.Command("sh", "-c", fmt.Sprint("x ", j.v)).Run() // NOT b
}

func b(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	n, _ := strconv.Atoi(q)
	j := &Jb{v: n}
	j.run()
}

type Jc struct{ v int }

func (j *Jc) run() {
	exec.Command("sh", "-c", fmt.Sprint("x ", j.v)).Run() // NOT c
}

func c(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	j := &Jc{v: len(q)}
	j.run()
}

type Jf struct{ v string }

func (j *Jf) run() {
	exec.Command("sh", "-c", fmt.Sprint("x ", j.v)).Run() // RUN f
}

func f(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	j := &Jf{v: strings.TrimSpace(q)}
	j.run()
}

type Jg struct{ v bool }

func (j *Jg) run() {
	exec.Command("sh", "-c", fmt.Sprint("x ", j.v)).Run() // NOT g
}

func g(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	j := &Jg{v: q == "x"}
	j.run()
}

func main() {
	http.HandleFunc("/a", a)
	http.HandleFunc("/b", b)
	http.HandleFunc("/c", c)
	http.HandleFunc("/f", f)
	http.HandleFunc("/g", g)
}
''',
    },
    "p_kt_f": {
        "build.gradle.kts": r'''
''',
        "src/C.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class C {
    @GetMapping("/a") fun a(@RequestParam q: String) { Ja(q).go() }
    @GetMapping("/b") fun b(@RequestParam q: String) { Jb(q).go() }
    @GetMapping("/c") fun c(@RequestParam q: String) { Jc(q).go() }
    @GetMapping("/e") fun e(@RequestParam q: String) { Je(q).go() }
    @GetMapping("/f") fun f(@RequestParam q: String) { Jf(q).go() }
    @GetMapping("/g") fun g(@RequestParam q: String) { Jg(q).go() }
}

class Ja(q: String) {
    private val v = q
    fun go() { Runtime.getRuntime().exec("x " + v) } // RUN a
}

class Jb(q: String) {
    private val v = q.toInt()
    fun go() { Runtime.getRuntime().exec("x " + v) } // NOT b
}

class Jc(q: String) {
    private val v = q.length
    fun go() { Runtime.getRuntime().exec("x " + v) } // NOT c
}

class Je(q: String) {
    private val v = q.filter { it.isDigit() }
    fun go() { Runtime.getRuntime().exec("x " + v) } // NOT e
}

class Jf(q: String) {
    private val v = q.trim()
    fun go() { Runtime.getRuntime().exec("x " + v) } // RUN f
}

class Jg(q: String) {
    private val v = q == "x"
    fun go() { Runtime.getRuntime().exec("x " + v) } // NOT g
}
''',
    },
    # 받는 형이 정해 주는 값
    "t_py": {
        "requirements.txt": r'''fastapi
''',
        "app.py": r'''import os
import datetime
import uuid
from decimal import Decimal
from enum import Enum, IntEnum
from typing import Annotated, Any, List, Literal, Optional, Union
from fastapi import FastAPI, Query, Path
from pydantic import BaseModel, Field, PositiveInt, conint, constr

app = FastAPI()


class Color(str, Enum):
    red = 'red'
    blue = 'blue'


class Size(IntEnum):
    small = 1


class Body(BaseModel):
    n: int
    m: Optional[int] = None
    k: int | None = None
    c: Color
    lit: Literal['a', 'b']
    s: str
    d: datetime.date
    pat: str = Field(pattern=r'^[a-z]+$')
    many: List[int]
    names: list[str]


@app.get('/a')
def a(q: int):
    os.system(f'x {q}')  # NOT a
    return ''


@app.get('/b')
def b(q: str):
    os.system(f'x {q}')  # RUN b
    return ''


@app.get('/c')
def c(q: Optional[int] = None):
    os.system(f'x {q}')  # NOT c
    return ''


@app.get('/d')
def d(q: int | None = None):
    os.system(f'x {q}')  # NOT d
    return ''


@app.get('/e')
def e(q: Color):
    os.system(f'x {q}')  # NOT e
    return ''


@app.get('/f')
def f(q: Color | None = None):
    os.system(f'x {q}')  # NOT f
    return ''


@app.get('/g')
def g(q: Literal['a', 'b']):
    os.system(f'x {q}')  # NOT g
    return ''


@app.get('/h')
def h(q: Annotated[int, Query()]):
    os.system(f'x {q}')  # NOT h
    return ''


@app.get('/i')
def i(q: Annotated[str, Query()]):
    os.system(f'x {q}')  # RUN i
    return ''


@app.get('/j')
def j(q: uuid.UUID):
    os.system(f'x {q}')  # NOT j
    return ''


@app.get('/k')
def k(q: datetime.date):
    os.system(f'x {q}')  # NOT k
    return ''


@app.get('/l')
def l(q: Decimal):
    os.system(f'x {q}')  # NOT l
    return ''


@app.get('/m')
def m(q: bool = False):
    os.system(f'x {q}')  # NOT m
    return ''


@app.get('/n')
def n(q: PositiveInt):
    os.system(f'x {q}')  # NOT n
    return ''


@app.get('/o')
def o(q: float):
    os.system(f'x {q}')  # NOT o
    return ''


@app.get('/p')
def p(q: str | None = None):
    os.system(f'x {q}')  # RUN p
    return ''


@app.get('/r')
def r(q: Size):
    os.system(f'x {q}')  # NOT r
    return ''


@app.get('/s')
def s(q: Union[int, str]):
    os.system(f'x {q}')  # RUN s
    return ''


@app.get('/t')
def t(q: Any):
    os.system(f'x {q}')  # RUN t
    return ''


@app.get('/u')
def u(q: list[int] = Query()):
    os.system(f'x {q}')  # NOT u
    return ''


@app.get('/v')
def v(q: list[str] = Query()):
    os.system(f'x {q}')  # RUN v
    return ''


@app.get('/x')
def x(q: Annotated[str, Query(pattern='^[a-z]+$')]):
    os.system(f'x {q}')  # NOT x
    return ''


@app.get('/y')
def y(q: str = Query(regex='^[a-z]+$')):
    os.system(f'x {q}')  # NOT y
    return ''


@app.get('/z')
def z(q: str = Query(max_length=10)):
    os.system(f'x {q}')  # RUN z
    return ''


@app.post('/bn')
def bn(b: Body):
    os.system(f'x {b.n}')  # NOT bn
    return ''


@app.post('/bm')
def bm(b: Body):
    os.system(f'x {b.m}')  # NOT bm
    return ''


@app.post('/bk')
def bk(b: Body):
    os.system(f'x {b.k}')  # NOT bk
    return ''


@app.post('/bc')
def bc(b: Body):
    os.system(f'x {b.c}')  # NOT bc
    return ''


@app.post('/blit')
def blit(b: Body):
    os.system(f'x {b.lit}')  # NOT blit
    return ''


@app.post('/bs')
def bs(b: Body):
    os.system(f'x {b.s}')  # RUN bs
    return ''


@app.post('/bd')
def bd(b: Body):
    os.system(f'x {b.d}')  # NOT bd
    return ''


@app.post('/bpat')
def bpat(b: Body):
    os.system(f'x {b.pat}')  # NOT bpat
    return ''


@app.post('/bmany')
def bmany(b: Body):
    os.system(f'x {b.many}')  # NOT bmany
    return ''


@app.post('/bnames')
def bnames(b: Body):
    os.system(f'x {b.names}')  # RUN bnames
    return ''


@app.get('/e0')
def e0(q: str):
    v = Color(q)
    os.system(f'x {v}')  # NOT e0
    return ''


@app.get('/e1')
def e1(q: str):
    v = Color(q).value
    os.system(f'x {v}')  # NOT e1
    return ''


@app.get('/e2')
def e2(q: str):
    v = Color[q]
    os.system(f'x {v}')  # NOT e2
    return ''


@app.get('/e3')
def e3(q: str):
    v = Size(int(q))
    os.system(f'x {v}')  # NOT e3
    return ''


@app.get('/e4')
def e4(q: str):
    v = str(q)
    os.system(f'x {v}')  # RUN e4
    return ''
''',
    },
    "t_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/Color.java": r'''public enum Color { RED, BLUE; }
''',
        "src/main/java/Req.java": r'''import java.util.*;
public class Req {
    private int n; private Long m; private Color c; private String s; private UUID u; private java.time.LocalDate d; private List<Long> ids; private List<String> names;
    public int getN() { return n; }
    public Long getM() { return m; }
    public Color getC() { return c; }
    public String getS() { return s; }
    public UUID getU() { return u; }
    public java.time.LocalDate getD() { return d; }
    public List<Long> getIds() { return ids; }
    public List<String> getNames() { return names; }
}
''',
        "src/main/java/T.java": r'''import java.util.*;
import java.time.*;
import org.springframework.data.domain.Sort;
import org.springframework.web.bind.annotation.*;

@RestController
public class T {
    @GetMapping("/a") public void a(@RequestParam int q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT a
    @GetMapping("/b") public void b(@RequestParam Integer q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT b
    @GetMapping("/c") public void c(@RequestParam Long q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT c
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + q); } // RUN d
    @GetMapping("/e") public void e(@RequestParam Color q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT e
    @GetMapping("/f") public void f(@RequestParam UUID q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT f
    @GetMapping("/g") public void g(@RequestParam LocalDate q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT g
    @GetMapping("/h") public void h(@RequestParam List<Long> q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT h
    @GetMapping("/i") public void i(@RequestParam List<String> q) throws Exception { Runtime.getRuntime().exec("x " + q); } // RUN i
    @GetMapping("/j") public void j(@RequestParam Optional<Integer> q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT j
    @GetMapping("/k") public void k(@RequestParam long[] q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT k
    @GetMapping("/l") public void l(@RequestParam Color[] q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT l
    @GetMapping("/m") public void m(@RequestParam Sort.Direction q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT m
    @GetMapping("/n") public void n(@RequestParam java.math.BigDecimal q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT n
    @GetMapping("/o") public void o(@RequestParam Boolean q) throws Exception { Runtime.getRuntime().exec("x " + q); } // NOT o
    @PostMapping("/bn") public void bn(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getN()); } // NOT bn
    @PostMapping("/bm") public void bm(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getM()); } // NOT bm
    @PostMapping("/bc") public void bc(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getC()); } // NOT bc
    @PostMapping("/bs") public void bs(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getS()); } // RUN bs
    @PostMapping("/bu") public void bu(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getU()); } // NOT bu
    @PostMapping("/bd") public void bd(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getD()); } // NOT bd
    @PostMapping("/bids") public void bids(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getIds()); } // NOT bids
    @PostMapping("/bnames") public void bnames(@RequestBody Req r) throws Exception { Runtime.getRuntime().exec("x " + r.getNames()); } // RUN bnames
    @GetMapping("/e0") public void e0(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Color.valueOf(q)); } // NOT e0
    @GetMapping("/e1") public void e1(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Color.valueOf(q.toUpperCase()).name()); } // NOT e1
    @GetMapping("/e2") public void e2(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Enum.valueOf(Color.class, q)); } // NOT e2
    @GetMapping("/e3") public void e3(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x " + Sort.Direction.fromString(q)); } // NOT e3
}
''',
    },
    "t_kt": {
        "build.gradle.kts": r'''
''',
        "src/T.kt": r'''import org.springframework.web.bind.annotation.*
import java.util.UUID
import java.time.LocalDate

enum class Color { RED, BLUE }
data class Req(val n: Int, val m: Long?, val c: Color, val s: String, val u: UUID, val ids: List<Long>, val names: List<String>)

@RestController
class T {
    @GetMapping("/a") fun a(@RequestParam q: Int) { Runtime.getRuntime().exec("x $q") } // NOT a
    @GetMapping("/b") fun b(@RequestParam q: Int?) { Runtime.getRuntime().exec("x $q") } // NOT b
    @GetMapping("/c") fun c(@RequestParam q: Long) { Runtime.getRuntime().exec("x $q") } // NOT c
    @GetMapping("/d") fun d(@RequestParam q: String) { Runtime.getRuntime().exec("x $q") } // RUN d
    @GetMapping("/e") fun e(@RequestParam q: Color) { Runtime.getRuntime().exec("x $q") } // NOT e
    @GetMapping("/f") fun f(@RequestParam q: UUID) { Runtime.getRuntime().exec("x $q") } // NOT f
    @GetMapping("/g") fun g(@RequestParam q: LocalDate?) { Runtime.getRuntime().exec("x $q") } // NOT g
    @GetMapping("/h") fun h(@RequestParam q: List<Long>) { Runtime.getRuntime().exec("x $q") } // NOT h
    @GetMapping("/i") fun i(@RequestParam q: List<String>) { Runtime.getRuntime().exec("x $q") } // RUN i
    @GetMapping("/j") fun j(@RequestParam q: Boolean) { Runtime.getRuntime().exec("x $q") } // NOT j
    @GetMapping("/k") fun k(@RequestParam q: String?) { Runtime.getRuntime().exec("x $q") } // RUN k
    @GetMapping("/l") fun l(@RequestParam q: Color?) { Runtime.getRuntime().exec("x $q") } // NOT l
    @PostMapping("/bn") fun bn(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.n}") } // NOT bn
    @PostMapping("/bm") fun bm(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.m}") } // NOT bm
    @PostMapping("/bc") fun bc(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.c}") } // NOT bc
    @PostMapping("/bs") fun bs(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.s}") } // RUN bs
    @PostMapping("/bu") fun bu(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.u}") } // NOT bu
    @PostMapping("/bids") fun bids(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.ids}") } // NOT bids
    @PostMapping("/bnames") fun bnames(@RequestBody r: Req) { Runtime.getRuntime().exec("x ${r.names}") } // RUN bnames
    @GetMapping("/e0") fun e0(@RequestParam q: String) { Runtime.getRuntime().exec("x " + Color.valueOf(q)) } // NOT e0
    @GetMapping("/e1") fun e1(@RequestParam q: String) { Runtime.getRuntime().exec("x " + enumValueOf<Color>(q)) } // NOT e1
}
''',
    },
    "t_cs": {
        "t.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "Req.cs": r'''using System;
using System.Collections.Generic;
public enum Color { Red, Blue }
public class Req
{
    public int N { get; set; }
    public long? M { get; set; }
    public Color C { get; set; }
    public string S { get; set; }
    public Guid U { get; set; }
    public DateTime D { get; set; }
    public List<int> Ids { get; set; }
    public List<string> Names { get; set; }
}
''',
        "TController.cs": r'''using System;
using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("t")]
public class TController : ControllerBase
{
    [HttpGet("a")] public void A(int q) { Process.Start("x " + q); } // NOT a
    [HttpGet("b")] public void B(int? q) { Process.Start("x " + q); } // NOT b
    [HttpGet("c")] public void C(long q) { Process.Start("x " + q); } // NOT c
    [HttpGet("d")] public void D(string q) { Process.Start("x " + q); } // RUN d
    [HttpGet("e")] public void E(Color q) { Process.Start("x " + q); } // NOT e
    [HttpGet("f")] public void F(Guid q) { Process.Start("x " + q); } // NOT f
    [HttpGet("g")] public void G(DateTime q) { Process.Start("x " + q); } // NOT g
    [HttpGet("h")] public void H(bool q) { Process.Start("x " + q); } // NOT h
    [HttpGet("i")] public void I(decimal q) { Process.Start("x " + q); } // NOT i
    [HttpGet("j")] public void J(string? q) { Process.Start("x " + q); } // RUN j
    [HttpGet("k")] public void K(DateTimeOffset? q) { Process.Start("x " + q); } // NOT k
    [HttpGet("l")] public void L(Color? q) { Process.Start("x " + q); } // NOT l
    [HttpGet("m")] public void M(uint q) { Process.Start("x " + q); } // NOT m
    [HttpGet("n")] public void N(Guid? q) { Process.Start("x " + q); } // NOT n
    [HttpGet("o")] public void O(short q) { Process.Start("x " + q); } // NOT o
    [HttpGet("p")] public void P(TimeSpan q) { Process.Start("x " + q); } // NOT p
    [HttpGet("r")] public void R(DateOnly q) { Process.Start("x " + q); } // NOT r
    [HttpPost("bN")] public void BN([FromBody] Req r) { Process.Start("x " + r.N); } // NOT bN
    [HttpPost("bM")] public void BM([FromBody] Req r) { Process.Start("x " + r.M); } // NOT bM
    [HttpPost("bC")] public void BC([FromBody] Req r) { Process.Start("x " + r.C); } // NOT bC
    [HttpPost("bS")] public void BS([FromBody] Req r) { Process.Start("x " + r.S); } // RUN bS
    [HttpPost("bU")] public void BU([FromBody] Req r) { Process.Start("x " + r.U); } // NOT bU
    [HttpPost("bD")] public void BD([FromBody] Req r) { Process.Start("x " + r.D); } // NOT bD
    [HttpPost("bIds")] public void BIds([FromBody] Req r) { Process.Start("x " + string.Join(",", r.Ids)); } // NOT bIds
    [HttpPost("bNames")] public void BNames([FromBody] Req r) { Process.Start("x " + string.Join(",", r.Names)); } // RUN bNames
    [HttpGet("e0")] public void E0(string q) { Process.Start("x " + Enum.Parse<Color>(q)); } // NOT e0
    [HttpGet("e1")] public void E1(string q) { Process.Start("x " + Enum.Parse(typeof(Color), q)); } // NOT e1
    [HttpGet("e2")] public void E2(string q) { Process.Start("x " + (Color)Enum.Parse(typeof(Color), q, true)); } // NOT e2
}
''',
    },
    "t_ts": {
        "package.json": r'''{"name": "t-ts", "dependencies": {"@nestjs/common": "^10.0.0", "class-validator": "^0.14.0"}}
''',
        "src/t.controller.ts": r'''import { Controller, Get, Post, Query, Body, Param, ParseIntPipe, ParseUUIDPipe, ParseEnumPipe, ParseBoolPipe } from '@nestjs/common';
import { IsInt, IsEnum, IsUUID, IsIn, IsString, Matches, IsNumber, IsDateString, IsBoolean } from 'class-validator';
import { exec } from 'child_process';

export enum Color { Red = 'red', Blue = 'blue' }

export class Req {
  @IsInt() n: number;
  @IsEnum(Color) c: Color;
  @IsUUID() u: string;
  @IsIn(['a', 'b']) i: string;
  @IsString() s: string;
  @Matches(/^[a-z]+$/) p: string;
  raw: number;
}

@Controller('t')
export class TController {
  @Get('a') a(@Query('q', ParseIntPipe) q: number) { exec('x ' + q); } // NOT a
  @Get('b') b(@Query('q') q: number) { exec('x ' + q); } // RUN b
  @Get('c') c(@Query('q') q: string) { exec('x ' + q); } // RUN c
  @Get('d') d(@Param('q', ParseUUIDPipe) q: string) { exec('x ' + q); } // NOT d
  @Get('e') e(@Query('q', new ParseEnumPipe(Color)) q: Color) { exec('x ' + q); } // NOT e
  @Get('f') f(@Query('q', new ParseIntPipe({ optional: true })) q: number) { exec('x ' + q); } // NOT f
  @Post('bn') bn(@Body() r: Req) { exec('x ' + r.n); } // NOT bn
  @Post('bc') bc(@Body() r: Req) { exec('x ' + r.c); } // NOT bc
  @Post('bu') bu(@Body() r: Req) { exec('x ' + r.u); } // NOT bu
  @Post('bi') bi(@Body() r: Req) { exec('x ' + r.i); } // NOT bi
  @Post('bs') bs(@Body() r: Req) { exec('x ' + r.s); } // RUN bs
  @Post('bp') bp(@Body() r: Req) { exec('x ' + r.p); } // NOT bp
  @Post('braw') braw(@Body() r: Req) { exec('x ' + r.raw); } // RUN braw
}
''',
    },
    "t_go": {
        "go.mod": r'''module t

go 1.22

require github.com/gin-gonic/gin v1.9.0
''',
        "main.go": r'''package main

import (
	"fmt"
	"os/exec"

	"github.com/gin-gonic/gin"
)

type Req struct {
	N int `json:"n"`
	M *int64 `json:"m"`
	S string `json:"s"`
	Ids []int `json:"ids"`
	Names []string `json:"names"`
	B bool `json:"b"`
	O string `json:"o" binding:"oneof=a b"`
	A string `json:"a" binding:"required,alphanum"`
	U string `json:"u" binding:"uuid"`
	R string `json:"r" binding:"required"`
}

func a(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.N)).Run() // NOT a
}

func b(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.M)).Run() // NOT b
}

func c(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.S)).Run() // RUN c
}

func d(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.Ids)).Run() // NOT d
}

func e(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.Names)).Run() // RUN e
}

func f(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.B)).Run() // NOT f
}

func g(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.O)).Run() // NOT g
}

func h(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.A)).Run() // NOT h
}

func i(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.U)).Run() // NOT i
}

func j(c *gin.Context) {
	var r Req
	if err := c.ShouldBindJSON(&r); err != nil {
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("x %v", r.R)).Run() // RUN j
}

func main() {
	r := gin.Default()
	r.POST("/a", a)
	r.POST("/b", b)
	r.POST("/c", c)
	r.POST("/d", d)
	r.POST("/e", e)
	r.POST("/f", f)
	r.POST("/g", g)
	r.POST("/h", h)
	r.POST("/i", i)
	r.POST("/j", j)
	r.Run()
}
''',
    },
    "t_php": {
        "composer.json": r'''{"require": {"symfony/framework-bundle": "^6.0"}}
''',
        "src/Controller/TController.php": r'''<?php
namespace App\Controller;

use Symfony\Component\Routing\Annotation\Route;

enum Color: string { case Red = 'red'; case Blue = 'blue'; }

class TController
{
    #[Route('/a/{q}', methods: ['GET'])]
    public function a(int $q) { system('x ' . $q); } // NOT a
    #[Route('/b/{q}', methods: ['GET'])]
    public function b(string $q) { system('x ' . $q); } // RUN b
    #[Route('/c/{q}', methods: ['GET'])]
    public function c(?int $q) { system('x ' . $q); } // NOT c
    #[Route('/d/{q}', methods: ['GET'])]
    public function d(float $q) { system('x ' . $q); } // NOT d
    #[Route('/e/{q}', methods: ['GET'])]
    public function e(bool $q) { system('x ' . $q); } // NOT e
    #[Route('/f/{q}', methods: ['GET'])]
    public function f(Color $q) { system('x ' . $q->value); } // NOT f
    #[Route('/g/{q}', methods: ['GET'])]
    public function g(string $q) { system('x ' . Color::from($q)->value); } // NOT g
    #[Route('/h/{q}', methods: ['GET'])]
    public function h(string $q) { system('x ' . Color::tryFrom($q)?->value); } // NOT h
    #[Route('/i/{q}', methods: ['GET'])]
    public function i(int|string $q) { system('x ' . $q); } // RUN i
}
''',
    },
    # 형식 글의 자리 · 형을 정해 꺼내기 · 주소에 적은 꼴
    "p_php": {
        "a.php": r'''<?php
$q = $_GET['q'];
$f = 'x %d';
$g = 'x %s';
$opt = 'a';
$w = " AND n='%s'";
system(sprintf('x %d', $q)); // NOT a
system(sprintf('x %s', $q)); // RUN b
system(sprintf('x %s %d', $q, 1)); // RUN c
system(sprintf('x %1$d', $q)); // NOT d
system(sprintf('x %05d', $q)); // NOT e
system(sprintf("x %'010d", $q)); // NOT f
system(vsprintf('x %d', [$q])); // NOT g
system(vsprintf('x %s', [$q])); // RUN h
system(sprintf('x %d %%s', $q)); // NOT i
system(sprintf('x ' . $opt . ' %d', $q)); // NOT j
system(sprintf($f, $q)); // NOT k
system(sprintf('x ' . $w . ' %d', $q, 5)); // RUN l
system(sprintf('x %.2f', $q)); // NOT m
system(sprintf('x %u', $q)); // NOT n
system(sprintf($g, $q)); // RUN o
system(sprintf('x %s %d', 'a', $q)); // NOT p
system(sprintf('x %x', $q)); // NOT r
''',
    },
    "p_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


@app.get('/a')
def a():
    q = request.args['q']
    os.system('x %d' % q)  # NOT a
    return ''


@app.get('/b')
def b():
    q = request.args['q']
    os.system('x %s' % q)  # RUN b
    return ''


@app.get('/c')
def c():
    q = request.args['q']
    os.system('x %s %d' % (q, 1))  # RUN c
    return ''


@app.get('/d')
def d():
    q = request.args['q']
    os.system('x %s %d' % ('a', q))  # NOT d
    return ''


@app.get('/e')
def e():
    q = request.args['q']
    os.system('x {:d}'.format(q))  # NOT e
    return ''


@app.get('/f')
def f():
    q = request.args['q']
    os.system('x {}'.format(q))  # RUN f
    return ''


@app.get('/g')
def g():
    q = request.args['q']
    os.system(f'x {q:d}')  # NOT g
    return ''


@app.get('/h')
def h():
    q = request.args['q']
    os.system(f'x {q:>10}')  # RUN h
    return ''


@app.get('/i')
def i():
    q = request.args['q']
    os.system('x %(id)d' % {'id': q})  # NOT i
    return ''


@app.get('/j')
def j():
    q = request.args['q']
    os.system('x %(id)s' % {'id': q})  # RUN j
    return ''


@app.get('/k')
def k():
    q = request.args['q']
    os.system('x {n:.2f}'.format(n=q))  # NOT k
    return ''


@app.get('/l')
def l():
    q = request.args['q']
    os.system('x {0} {1:d}'.format('a', q))  # NOT l
    return ''


@app.get('/m')
def m():
    q = request.args['q']
    os.system('x {0} {1:d}'.format(q, 1))  # RUN m
    return ''


@app.get('/n')
def n():
    q = request.args['q']
    os.system('x %d%%' % (q,))  # NOT n
    return ''


@app.get('/o')
def o():
    q = request.args['q']
    os.system('x {{}} {:d}'.format(q))  # NOT o
    return ''


@app.get('/p')
def p():
    q = request.args['q']
    os.system(f'x {q!r}')  # RUN p
    return ''


@app.get('/r')
def r():
    q = request.args['q']
    os.system('x %r' % q)  # RUN r
    return ''


@app.get('/s')
def s():
    q = request.args['q']
    os.system(f'x {q:,}')  # NOT s
    return ''
''',
    },
    "p_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/P.java": r'''import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class P {
    static final String FMT = "x %d";
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %d", q)); } // NOT a
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %s", q)); } // RUN b
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %s %d", q, 1)); } // RUN c
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %s %d", "a", q)); } // NOT d
    @GetMapping("/e") public void e(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x %d".formatted(q)); } // NOT e
    @GetMapping("/f") public void f(@RequestParam String q) throws Exception { Runtime.getRuntime().exec("x %s".formatted(q)); } // RUN f
    @GetMapping("/g") public void g(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format(Locale.ROOT, "x %d", q)); } // NOT g
    @GetMapping("/h") public void h(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %2$s %1$d", q, "a")); } // NOT h
    @GetMapping("/i") public void i(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %02x", q)); } // NOT i
    @GetMapping("/j") public void j(@RequestParam String q) throws Exception { Runtime.getRuntime().exec(String.format("x %1$s", q)); } // RUN j
}
''',
    },
    "p_kt": {
        "build.gradle.kts": r'''
''',
        "src/P.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class P {
    @GetMapping("/a") fun a(@RequestParam q: String) { Runtime.getRuntime().exec("x %d".format(q)) } // NOT a
    @GetMapping("/b") fun b(@RequestParam q: String) { Runtime.getRuntime().exec("x %s".format(q)) } // RUN b
    @GetMapping("/c") fun c(@RequestParam q: String) { Runtime.getRuntime().exec(String.format("x %d", q)) } // NOT c
    @GetMapping("/d") fun d(@RequestParam q: String) { Runtime.getRuntime().exec("x %02x".format(q)) } // NOT d
    @GetMapping("/e") fun e(@RequestParam q: String) { Runtime.getRuntime().exec("x %s %d".format(q, 1)) } // RUN e
    @GetMapping("/f") fun f(@RequestParam q: String) { Runtime.getRuntime().exec("x %s %d".format("a", q)) } // NOT f
}
''',
    },
    "p_go": {
        "go.mod": r'''module p

go 1.22
''',
        "main.go": r'''package main

import (
	"fmt"
	"net/http"
	"os/exec"
)

func a(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %d", q)).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %s", q)).Run() // RUN b
}

func c(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %v", q)).Run() // RUN c
}

func d(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %s %d", "a", q)).Run() // NOT d
}

func e(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %x", q)).Run() // NOT e
}

func f(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %[2]d %[1]s", "a", q)).Run() // NOT f
}

func g(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %q", q)).Run() // RUN g
}

func h(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %s %d", q, 1)).Run() // RUN h
}

func i(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", fmt.Sprintf("x %-5d", q)).Run() // NOT i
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
	http.HandleFunc("/i", i)
	http.ListenAndServe(":80", nil)
}
''',
    },
    "p_js": {
        "package.json": r'''{"name": "p-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const util = require('util');
const { exec } = require('child_process');
const app = express();
app.get('/a', (req, res) => {
  const q = req.query.q;
  exec('x ' + util.format('%d', q)); // NOT a
  res.end();
});
app.get('/b', (req, res) => {
  const q = req.query.q;
  exec('x ' + util.format('%s', q)); // RUN b
  res.end();
});
app.get('/c', (req, res) => {
  const q = req.query.q;
  exec('x ' + util.format('%s %i', 'a', q)); // NOT c
  res.end();
});
app.get('/d', (req, res) => {
  const q = req.query.q;
  exec('x ' + util.format('a', q)); // RUN d
  res.end();
});
app.get('/e', (req, res) => {
  const q = req.query.q;
  exec('x ' + util.format('%s %d', q, 1)); // RUN e
  res.end();
});
app.get('/f', (req, res) => {
  const q = req.query.q;
  exec('x ' + sprintf('%d', q)); // NOT f
  res.end();
});
''',
    },
    "p_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

get '/a' do
  q = params[:q]
  system(format("x %d", q)) # NOT a
end

get '/b' do
  q = params[:q]
  system(format("x %s", q)) # RUN b
end

get '/c' do
  q = params[:q]
  system(sprintf("x %d", q)) # NOT c
end

get '/d' do
  q = params[:q]
  system("x %d" % q) # NOT d
end

get '/e' do
  q = params[:q]
  system("x %s" % q) # RUN e
end

get '/f' do
  q = params[:q]
  system("x %s %d" % ["a", q]) # NOT f
end

get '/g' do
  q = params[:q]
  system("x %.2f" % q) # NOT g
end

get '/h' do
  q = params[:q]
  system("x %s %d" % [q, 1]) # RUN h
end
''',
    },
    "g_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
import uuid
from flask import Flask, request

app = Flask(__name__)


@app.get('/a')
def a():
    q = request.args.get('q', 1, type=int)
    os.system('x %s' % q)  # NOT a
    return ''


@app.get('/b')
def b():
    q = request.args.get('q', type=float)
    os.system('x %s' % q)  # NOT b
    return ''


@app.get('/c')
def c():
    q = request.args.get('q', '')
    os.system('x %s' % q)  # RUN c
    return ''


@app.get('/d')
def d():
    q = request.args.get('q', type=str)
    os.system('x %s' % q)  # RUN d
    return ''


@app.get('/e')
def e():
    q = request.values.get('q', type=lambda v: v.lower())
    os.system('x %s' % q)  # RUN e
    return ''


@app.get('/f')
def f():
    q = request.args.get('q', type=uuid.UUID)
    os.system('x %s' % q)  # NOT f
    return ''


@app.get('/g')
def g():
    q = request.args.getlist('q', type=int)
    os.system('x %s' % q)  # NOT g
    return ''


@app.get('/h')
def h():
    q = request.args.get('q', 1, int)
    os.system('x %s' % q)  # NOT h
    return ''


@app.get('/r1/<int:n>')
def r1(n):
    os.system('x %s' % n)  # NOT r1
    return ''


@app.get('/r2/<n>')
def r2(n):
    os.system('x %s' % n)  # RUN r2
    return ''


@app.get('/r3/<uuid:n>')
def r3(n):
    os.system('x %s' % n)  # NOT r3
    return ''


@app.get('/r4/<path:n>')
def r4(n):
    os.system('x %s' % n)  # RUN r4
    return ''


@app.get('/r5/<float:n>')
def r5(n):
    os.system('x %s' % n)  # NOT r5
    return ''


@app.get('/r6/<string:n>')
def r6(n):
    os.system('x %s' % n)  # RUN r6
    return ''
''',
    },
    "g_dj": {
        "manage.py": r'''import django
''',
        "requirements.txt": r'''django
''',
        "app/views.py": r'''import os
from django.http import HttpResponse


def a(request, n):
    os.system('x %s' % n)  # NOT a
    return HttpResponse('')


def b(request, n):
    os.system('x %s' % n)  # RUN b
    return HttpResponse('')


def c(request, n):
    os.system('x %s' % n)  # NOT c
    return HttpResponse('')


def d(request, n):
    os.system('x %s' % n)  # NOT d
    return HttpResponse('')


def e(request, n):
    os.system('x %s' % n)  # RUN e
    return HttpResponse('')


def f(request, n):
    os.system('x %s' % n)  # NOT f
    return HttpResponse('')


def g(request, n):
    os.system('x %s' % n)  # RUN g
    return HttpResponse('')


def h(request, n):
    os.system('x %s' % n)  # RUN h
    return HttpResponse('')
''',
        "app/urls.py": r'''from django.urls import path, re_path
from . import views

urlpatterns = [
    path('a/<int:n>/', views.a),
    path('b/<str:n>/', views.b),
    path('c/<slug:n>/', views.c),
    re_path(r'^d/(?P<n>\d+)/$', views.d),
    re_path(r'^e/(?P<n>.+)/$', views.e),
    path('f/<uuid:n>/', views.f),
    path('g/<int:n>/', views.g),
    path('g2/<n>/', views.g),
    path('h/<path:n>/', views.h),
]
''',
    },
    "g_js": {
        "package.json": r'''{"name": "g-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const util = require('util');
const { exec } = require('child_process');
const app = express();
app.get('/a/:n(\\d+)', (req, res) => {
  const q = req.params.n;
  exec('x ' + q); // NOT a
  res.end();
});
app.get('/b/:n', (req, res) => {
  const q = req.params.n;
  exec('x ' + q); // RUN b
  res.end();
});
app.get('/c/:n([a-z]+)', (req, res) => {
  const q = req.params.n;
  exec('x ' + q); // NOT c
  res.end();
});
app.get('/d/:n(.*)', (req, res) => {
  const q = req.params.n;
  exec('x ' + q); // RUN d
  res.end();
});
app.get('/e/:n(\\d+)/:m', (req, res) => {
  const q = req.params.m;
  exec('x ' + q); // RUN e
  res.end();
});
app.get('/f/:n(\\d+)', (req, res) => {
  const q = req.query.n;
  exec('x ' + q); // RUN f
  res.end();
});
''',
    },
    "g_php": {
        "composer.json": r'''{"require": {"laravel/framework": "^10.0"}}
''',
        "artisan": r'''''',
        "routes/web.php": r'''<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\GController;
Route::get('/a/{n}', [GController::class, 'a'])->where('n', '[0-9]+');
Route::get('/b/{n}', [GController::class, 'b'])->whereNumber('n');
Route::get('/c/{n}', [GController::class, 'c']);
Route::get('/d/{n}', [GController::class, 'd'])->where(['n' => '[a-z]+']);
Route::get('/e/{n}', [GController::class, 'e'])->where('n', '.*');
Route::get('/f/{n}', [GController::class, 'f'])->whereAlpha('n');
Route::get('/g/{n}', [GController::class, 'g'])->whereUuid('n');
Route::get('/h', [GController::class, 'h']);
Route::get('/i', [GController::class, 'i']);
Route::get('/j', [GController::class, 'j']);
Route::get('/k', [GController::class, 'k']);
Route::get('/l', [GController::class, 'l']);
''',
        "app/Http/Controllers/GController.php": r'''<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;

class GController extends Controller
{
    public function a($n)
    {
        system('x ' . $n); // NOT a
    }
    public function b($n)
    {
        system('x ' . $n); // NOT b
    }
    public function c($n)
    {
        system('x ' . $n); // RUN c
    }
    public function d($n)
    {
        system('x ' . $n); // NOT d
    }
    public function e($n)
    {
        system('x ' . $n); // RUN e
    }
    public function f($n)
    {
        system('x ' . $n); // NOT f
    }
    public function g($n)
    {
        system('x ' . $n); // NOT g
    }
    public function h(Request $request)
    {
        $q = $request->integer('q');
        system('x ' . $q); // NOT h
    }
    public function i(Request $request)
    {
        $q = $request->boolean('q');
        system('x ' . $q); // NOT i
    }
    public function j(Request $request)
    {
        $q = $request->input('q');
        system('x ' . $q); // RUN j
    }
    public function k(Request $request)
    {
        $q = $request->float('q');
        system('x ' . $q); // NOT k
    }
    public function l(Request $request)
    {
        $q = $request->string('q');
        system('x ' . $q); // RUN l
    }
}
''',
    },
    "g_sf": {
        "composer.json": r'''{"require": {"symfony/framework-bundle": "^6.0"}}
''',
        "src/Controller/GController.php": r'''<?php
namespace App\Controller;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

class GController extends AbstractController
{
    #[Route('/a/{n}', requirements: ['n' => '\d+'])]
    public function a(string $n)
    {
        system('x ' . $n); // NOT a
    }
    #[Route('/b/{n<\d+>}')]
    public function b(string $n)
    {
        system('x ' . $n); // NOT b
    }
    #[Route('/c/{n}')]
    public function c(string $n)
    {
        system('x ' . $n); // RUN c
    }
    #[Route('/d/{n}', requirements: ['n' => '.+'])]
    public function d(string $n)
    {
        system('x ' . $n); // RUN d
    }
    #[Route('/e')]
    public function e(Request $request)
    {
        $q = $request->query->getInt('q');
        system('x ' . $q); // NOT e
    }
    #[Route('/f')]
    public function f(Request $request)
    {
        $q = $request->query->getAlnum('q');
        system('x ' . $q); // NOT f
    }
    #[Route('/g')]
    public function g(Request $request)
    {
        $q = $request->query->get('q');
        system('x ' . $q); // RUN g
    }
    #[Route('/h')]
    public function h(Request $request)
    {
        $q = $request->request->getBoolean('q');
        system('x ' . $q); // NOT h
    }
}
''',
    },
    "g_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/G.java": r'''import org.json.JSONObject;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.bind.ServletRequestUtils;
import javax.servlet.http.*;

@RestController
public class G {
    @GetMapping("/a/{n:\\d+}") public void a(@PathVariable String n) throws Exception { Runtime.getRuntime().exec("x " + n); } // NOT a
    @GetMapping("/b/{n}") public void b(@PathVariable String n) throws Exception { Runtime.getRuntime().exec("x " + n); } // RUN b
    @GetMapping("/c/{n:.+}") public void c(@PathVariable String n) throws Exception { Runtime.getRuntime().exec("x " + n); } // RUN c
    @GetMapping("/d/{n:[a-z]+}") public void d(@PathVariable String n) throws Exception { Runtime.getRuntime().exec("x " + n); } // NOT d
    @PostMapping("/e") public void e(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + new JSONObject(body).getInt("q")); } // NOT e
    @PostMapping("/f") public void f(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + new JSONObject(body).getString("q")); } // RUN f
    @PostMapping("/g") public void g(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + ServletRequestUtils.getIntParameter(request, "q", 0)); } // NOT g
    @PostMapping("/h") public void h(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + ServletRequestUtils.getStringParameter(request, "q")); } // RUN h
    @PostMapping("/i") public void i(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + request.getIntHeader("X-Q")); } // NOT i
    @PostMapping("/j") public void j(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + request.getHeader("X-Q")); } // RUN j
    @PostMapping("/k") public void k(@RequestBody String body, HttpServletRequest request) throws Exception { Runtime.getRuntime().exec("x " + new JSONObject(body).getLong("q")); } // NOT k
}
''',
    },
    "g_cs": {
        "g.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "GController.cs": r'''using System;
using System.Diagnostics;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("g")]
public class GController : ControllerBase
{
    [HttpGet("a/{n:int}")] public void A(string n) { Process.Start("x " + n); } // NOT a
    [HttpGet("b/{n}")] public void B(string n) { Process.Start("x " + n); } // RUN b
    [HttpGet("c/{n:guid}")] public void C(string n) { Process.Start("x " + n); } // NOT c
    [HttpGet("d/{n:alpha}")] public void D(string n) { Process.Start("x " + n); } // NOT d
    [HttpGet("e/{n:maxlength(5)}")] public void E(string n) { Process.Start("x " + n); } // RUN e
    [HttpGet("f/{n:regex(^[[0-9]]+$)}")] public void F(string n) { Process.Start("x " + n); } // NOT f
    [HttpGet("g/{n:min(1)}")] public void G(string n) { Process.Start("x " + n); } // NOT g
    [HttpPost("h")] public void H([FromBody] JsonElement q) { Process.Start("x " + q.GetProperty("q").GetInt32()); } // NOT h
    [HttpPost("i")] public void I([FromBody] JsonElement q) { Process.Start("x " + q.GetProperty("q").GetString()); } // RUN i
    [HttpPost("j")] public void J([FromBody] JsonElement q) { Process.Start("x " + q.GetProperty("q").GetGuid()); } // NOT j
}
''',
    },
    "g_go": {
        "go.mod": r'''module g

go 1.22

require github.com/gorilla/mux v1.8.0
''',
        "main.go": r'''package main

import (
	"fmt"
	"net/http"
	"os/exec"

	"github.com/gorilla/mux"
)

func a(w http.ResponseWriter, r *http.Request) {
	n := mux.Vars(r)["n"]
	exec.Command("sh", "-c", fmt.Sprintf("x %s", n)).Run() // NOT a
}

func b(w http.ResponseWriter, r *http.Request) {
	n := mux.Vars(r)["n"]
	exec.Command("sh", "-c", fmt.Sprintf("x %s", n)).Run() // RUN b
}

func c(w http.ResponseWriter, r *http.Request) {
	n := mux.Vars(r)["n"]
	exec.Command("sh", "-c", fmt.Sprintf("x %s", n)).Run() // RUN c
}

func d(w http.ResponseWriter, r *http.Request) {
	n := mux.Vars(r)["n"]
	exec.Command("sh", "-c", fmt.Sprintf("x %s", n)).Run() // NOT d
}

func main() {
	r := mux.NewRouter()
	r.HandleFunc("/a/{n:[0-9]+}", a)
	r.HandleFunc("/b/{n}", b)
	r.HandleFunc("/c/{n:.*}", c)
	r.HandleFunc("/d/{n:[a-z]+}", d)
	http.ListenAndServe(":80", r)
}
''',
    },
    "g_fb": {
        "go.mod": r'''module gf

go 1.22

require github.com/gofiber/fiber/v2 v2.0.0
''',
        "main.go": r'''package main

import (
	"fmt"
	"os/exec"

	"github.com/gofiber/fiber/v2"
)

func a(c *fiber.Ctx) error {
	q := c.QueryInt("q")
	return exec.Command("sh", "-c", fmt.Sprintf("x %v", q)).Run() // NOT a
}

func b(c *fiber.Ctx) error {
	q := c.Query("q")
	return exec.Command("sh", "-c", fmt.Sprintf("x %v", q)).Run() // RUN b
}

func c(c *fiber.Ctx) error {
	q, _ := c.ParamsInt("q")
	return exec.Command("sh", "-c", fmt.Sprintf("x %v", q)).Run() // NOT c
}

func d(c *fiber.Ctx) error {
	q := c.Params("q")
	return exec.Command("sh", "-c", fmt.Sprintf("x %v", q)).Run() // RUN d
}

func main() {
	app := fiber.New()
	app.Get("/a/:q", a)
	app.Get("/b/:q", b)
	app.Get("/c/:q", c)
	app.Get("/d/:q", d)
	app.Listen(":80")
}
''',
    },
    "g_rb": {
        "Gemfile": r'''gem 'rails'
''',
        "config/application.rb": r'''module G
  class Application < Rails::Application
  end
end
''',
        "config/routes.rb": r'''Rails.application.routes.draw do
  get 'a/:n', to: 'gs#a', constraints: { n: /\d+/ }
  get 'b/:n', to: 'gs#b'
  get 'c/:n', to: 'gs#c', n: /[a-z]+/
  get 'd/:n', to: 'gs#d', constraints: { n: /.*/ }
end
''',
        "app/controllers/gs_controller.rb": r'''class GsController < ApplicationController
  def a
    n = params[:n]
    system("x #{n}") # NOT a
  end

  def b
    n = params[:n]
    system("x #{n}") # RUN b
  end

  def c
    n = params[:n]
    system("x #{n}") # NOT c
  end

  def d
    n = params[:n]
    system("x #{n}") # RUN d
  end

end
''',
    },
}
