"""값의 흐름 시험(flow_forms_test.py)의 표본. 줄 끝의 `// RUN 이름` 은 보낸 값이 닿는 줄, `// NOT 이름` 은 닿지 않는 줄이다.

이 시험을 위해 지어낸 것이다. 고치면서 함께 늘려 온 표본이라, 여기서 다 맞는다는 것이 처음 보는 코드에서도 다 맞는다는 뜻은 아니다.
"""
SRC = {
    # 고리 · 콜백이 하나씩 받는 값
    "e_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/A.java": r'''import java.util.*;
import java.util.stream.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class A {
    @PostMapping("/a")
    public void a(@RequestBody List<String> cmds) {
        cmds.forEach(x -> Runtime.getRuntime().exec(x)); // RUN a
    }

    @PostMapping("/b")
    public void b(@RequestParam String cmd) {
        Optional.ofNullable(cmd).ifPresent(v -> Runtime.getRuntime().exec(v)); // RUN b
    }

    @PostMapping("/c")
    public void c(@RequestBody Order order) {
        order.getItems().stream().map(i -> i.getName()).forEach(n -> Runtime.getRuntime().exec(n)); // RUN c
    }

    @PostMapping("/d")
    public void d(@RequestBody Map<String, String> m) {
        for (Map.Entry<String, String> e : m.entrySet()) {
            Runtime.getRuntime().exec(e.getValue()); // RUN d
        }
    }

    @PostMapping("/e")
    public void e(@RequestBody Order order) {
        repo.findAll().forEach(x -> Runtime.getRuntime().exec(x.getName())); // NOT e
    }

    @PostMapping("/f")
    public void f(@RequestBody Map<String, String> m) {
        m.forEach((k, v) -> Runtime.getRuntime().exec(v)); // RUN f
    }
}
''',
    },
    "e_kt": {
        "build.gradle.kts": r'''plugins { kotlin("jvm") }
''',
        "src/A.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class A(private val repo: Repo) {
    @PostMapping("/a")
    fun a(@RequestBody cmds: List<String>) {
        cmds.forEach { Runtime.getRuntime().exec(it) } // RUN a
    }

    @PostMapping("/b")
    fun b(@RequestParam cmd: String?) {
        cmd?.let { v -> Runtime.getRuntime().exec(v) } // RUN b
    }

    @PostMapping("/c")
    fun c(@RequestBody order: Order) {
        order.items.map { it.name }.forEach { n -> Runtime.getRuntime().exec(n) } // RUN c
    }

    @PostMapping("/e")
    fun e(@RequestBody order: Order) {
        repo.findAll().forEach { Runtime.getRuntime().exec(it.name) } // NOT e
    }
}
''',
    },
    "e_js": {
        "package.json": r'''{"name":"a","dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require("express");
const { exec } = require("child_process");
const app = express();
app.post("/a", (req, res) => {
  req.body.cmds.forEach((x) => exec(x)); // RUN a
});
app.post("/b", (req, res) => {
  const { items } = req.body;
  items.map((i) => {
    exec(i.cmd); // RUN b
  });
});
app.post("/c", async (req, res) => {
  await Promise.all(req.body.items.map(async ({ cmd }) => exec(cmd))); // RUN c
});
app.post("/d", (req, res) => {
  for (const x of req.body.cmds) {
    exec(x); // RUN d
  }
});
app.post("/e", async (req, res) => {
  const rows = await db.orders.findAll();
  rows.forEach((r) => exec(r.cmd)); // NOT e
});
app.post("/f", (req, res) => {
  Object.entries(req.body).forEach(([k, v]) => exec(v)); // RUN f
});
app.post("/g", (req, res) => {
  Object.keys(req.body).forEach((k) => {
    exec(req.body[k]); // RUN g
  });
});
app.listen(1);
''',
    },
    "e_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    [os.system(x) for x in request.json["cmds"]]  # RUN a


@app.post("/b")
def b():
    for x in request.json["cmds"]:
        os.system(x["cmd"])  # RUN b


@app.post("/c")
def c():
    list(map(lambda x: os.system(x), request.json["cmds"]))  # RUN c


@app.post("/d")
def d():
    for k, v in request.form.items():
        os.system(v)  # RUN d


@app.post("/e")
def e():
    for x in Order.query.all():
        os.system(x.cmd)  # NOT e


@app.post("/f")
def f():
    for i, x in enumerate(request.json["cmds"]):
        os.system(x)  # RUN f


@app.post("/g")
def g():
    cmds = [x["cmd"] for x in request.json["cmds"]]
    os.system(" ".join(cmds))  # RUN g
''',
    },
    "e_php": {
        "composer.json": r'''{"require": {"laravel/framework": "^10"}}
''',
        "routes/web.php": r'''<?php
use App\Http\Controllers\JobController;
Route::post('/a', [JobController::class, 'a']);
Route::post('/b', [JobController::class, 'b']);
Route::post('/c', [JobController::class, 'c']);
Route::post('/d', [JobController::class, 'd']);
Route::post('/e', [JobController::class, 'e']);
''',
        "app/Http/Controllers/JobController.php": r'''<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class JobController extends Controller
{
    public function a(Request $request)
    {
        foreach ($request->input('cmds') as $x) {
            system($x); // RUN a
        }
    }

    public function b(Request $request)
    {
        collect($request->input('cmds'))->each(function ($x) {
            system($x); // RUN b
        });
    }

    public function c(Request $request)
    {
        array_map(fn($x) => system($x), $request->input('cmds')); // RUN c
    }

    public function d(Request $request)
    {
        foreach ($request->all() as $k => $v) {
            system($v); // RUN d
        }
    }

    public function e(Request $request)
    {
        foreach (Order::all() as $o) {
            system($o->cmd); // NOT e
        }
    }
}
''',
    },
    "e_rb": {
        "Gemfile": r'''gem 'rails'
''',
        "config/routes.rb": r'''Rails.application.routes.draw do
  post "/a", to: "jobs#a"
  post "/b", to: "jobs#b"
  post "/c", to: "jobs#c"
  post "/e", to: "jobs#e"
end
''',
        "app/controllers/jobs_controller.rb": r'''class JobsController < ApplicationController
  def a
    params[:cmds].each { |x| system(x) } # RUN a
  end

  def b
    params[:items].each do |i|
      system(i[:cmd]) # RUN b
    end
  end

  def c
    params[:cmds].map(&:strip).each_with_index do |x, i|
      system(x) # RUN c
    end
  end

  def e
    Order.all.each { |o| system(o.cmd) } # NOT e
  end
end
''',
    },
    "e_go": {
        "go.mod": r'''module n

require github.com/gin-gonic/gin v1.9.0
''',
        "main.go": r'''package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

type Req struct {
	Cmds []string `json:"cmds"`
}

func A(c *gin.Context) {
	var r Req
	c.ShouldBindJSON(&r)
	for _, x := range r.Cmds {
		exec.Command("sh", "-c", x).Run() // RUN a
	}
}

func B(c *gin.Context) {
	for _, x := range c.QueryArray("cmd") {
		exec.Command("sh", "-c", x).Run() // RUN b
	}
}

func E(c *gin.Context) {
	var orders []Order
	db.Find(&orders)
	for _, o := range orders {
		exec.Command("sh", "-c", o.Cmd).Run() // NOT e
	}
}

func main() {
	r := gin.Default()
	r.POST("/a", A)
	r.POST("/b", B)
	r.POST("/e", E)
	r.Run()
}
''',
    },
    "e_cs": {
        "app.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "A.cs": r'''using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("[controller]")]
public class A : ControllerBase
{
    [HttpPost("a")]
    public void GetA([FromBody] List<string> cmds)
    {
        cmds.ForEach(x => Process.Start(x)); // RUN a
    }

    [HttpPost("b")]
    public void GetB([FromBody] Order order)
    {
        foreach (var i in order.Items)
        {
            Process.Start(i.Cmd); // RUN b
        }
    }

    [HttpPost("c")]
    public void GetC([FromBody] Order order)
    {
        var names = order.Items.Select(i => i.Cmd).ToList();
        Process.Start(names[0]); // RUN c
    }

    [HttpPost("e")]
    public void GetE([FromBody] Order order)
    {
        foreach (var o in _db.Orders.ToList())
        {
            Process.Start(o.Cmd); // NOT e
        }
    }
}
''',
    },
    # 한 함수 안 · 이름으로 넘긴 콜백 · 바깥 변수 · 모음에 쌓기 · 다른 실행 흐름으로 넘기기
    "f_js": {
        "package.json": r'''{"name":"a","dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require("express");
const { exec } = require("child_process");
const app = express();
function run(x) {
  exec(x); // RUN named
}
app.post("/named", (req, res) => { req.body.cmds.forEach(run); });
app.post("/a", (req, res) => {
  const parts = [];
  for (const x of req.body.cmds) parts.push(x);
  exec(parts.join(" ")); // RUN a
});
app.post("/b", (req, res) => {
  const d = {};
  d.cmd = req.body.cmd;
  exec(d.cmd); // RUN b
});
app.post("/c", (req, res) => {
  const o = { cmd: req.body.cmd, x: 1 };
  exec(o.cmd); // RUN c
});
app.post("/d", (req, res) => {
  const cmd = req.body.cmd;
  setTimeout(() => {
    exec(cmd); // RUN d
  }, 10);
});
app.post("/e", (req, res) => {
  const o = { ...DEFAULTS, ...req.body };
  exec(o.cmd); // RUN e
});
app.post("/f", (req, res) => {
  const o = Object.assign({}, DEFAULTS, req.body);
  exec(o.cmd); // RUN f
});
app.post("/g", (req, res) => {
  const m = new Map();
  m.set("cmd", req.body.cmd);
  exec(m.get("cmd")); // RUN g
});
app.post("/h", async (req, res) => {
  const [cmd, n] = await Promise.all([req.body.cmd, count()]);
  exec(cmd); // RUN h
});
app.post("/i", (req, res) => {
  let cmd;
  switch (req.body.kind) {
    case "a": cmd = req.body.cmd; break;
    default: cmd = "ls";
  }
  exec(cmd); // RUN i
});
app.post("/j", (req, res) => {
  const job = new Job(req.body.cmd);
  job.run();
});
class Job {
  constructor(cmd) { this.cmd = cmd; }
  run() {
    exec(this.cmd); // RUN j
  }
}
app.post("/k", (req, res) => {
  const { cmd = "ls", ...rest } = req.body;
  exec(rest.arg); // RUN k
});
app.post("/l", (req, res) => {
  const cmds = req.body.cmds.filter((x) => x).map((x) => `echo ${x}`);
  exec(cmds.join(";")); // RUN l
});
app.post("/m", (req, res) => {
  const args = ["-c", req.body.cmd];
  exec(args[1]); // RUN m
});
app.post("/n", (req, res) => {
  const cmd = req.body?.job?.cmd ?? "ls";
  exec(cmd); // RUN n
});
app.post("/o", (req, res) => {
  const args = [];
  args.push(...req.body.args);
  exec(args.join(" ")); // RUN o
});
app.listen(1);
''',
    },
    "f_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from flask import Flask, request

app = Flask(__name__)
pool = ThreadPoolExecutor()


def run(x):
    os.system(x)  # RUN named


@app.post("/named")
def named():
    list(map(run, request.json["cmds"]))


def run2(x):
    os.system(x)  # RUN pool


@app.post("/pool")
def pooled():
    pool.submit(run2, request.json["cmd"])


def run3(x):
    os.system(x)  # RUN thread


@app.post("/thread")
def threaded():
    threading.Thread(target=run3, args=(request.json["cmd"],)).start()


def run4(x, y):
    os.system(y)  # RUN partial


@app.post("/partial")
def partialed():
    f = partial(run4, 1)
    f(request.json["cmd"])


@app.post("/a")
def a():
    parts = []
    for x in request.json["cmds"]:
        parts.append(x)
    os.system(" ".join(parts))  # RUN a


@app.post("/b")
def b():
    d = {}
    d["cmd"] = request.json["cmd"]
    os.system(d["cmd"])  # RUN b


@app.post("/c")
def c():
    o = {"cmd": request.json["cmd"], "x": 1}
    os.system(o["cmd"])  # RUN c


@app.post("/d")
def d():
    cmd = request.json["cmd"]

    def inner():
        os.system(cmd)  # RUN d
    inner()


@app.post("/e")
def e():
    o = {**DEFAULTS, **request.json}
    os.system(o["cmd"])  # RUN e


@app.post("/f")
def f():
    o = dict(DEFAULTS)
    o.update(request.json)
    os.system(o["cmd"])  # RUN f


@app.post("/g")
def g():
    a, b = request.json["a"], request.json["b"]
    os.system(b)  # RUN g


@app.post("/h")
def h():
    if (cmd := request.json.get("cmd")):
        os.system(cmd)  # RUN h


@app.post("/i")
def i():
    cmds = list(filter(None, request.json["cmds"]))
    os.system(cmds[0])  # RUN i


class Job:
    def __init__(self, cmd):
        self.cmd = cmd

    def run(self):
        os.system(self.cmd)  # RUN j


@app.post("/j")
def j():
    Job(request.json["cmd"]).run()


@app.post("/k")
def k():
    cmd, *rest = request.json["cmds"]
    os.system(rest[0])  # RUN k


@app.post("/l")
def l():
    d = {k: v for k, v in request.json.items()}
    os.system(d["cmd"])  # RUN l


@app.post("/m")
def m():
    args = ["-c"]
    args += [request.json["cmd"]]
    os.system(args[1])  # RUN m


@app.post("/n")
def n():
    match request.json:
        case {"cmd": cmd}:
            os.system(cmd)  # RUN n


def gen(items):
    for x in items:
        yield x


@app.post("/o")
def o():
    for x in gen(request.json["cmds"]):
        os.system(x)  # RUN o
''',
    },
    "f_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/A.java": r'''import java.util.*;
import java.util.concurrent.*;
import java.util.stream.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class A {
    private final ExecutorService pool = Executors.newCachedThreadPool();

    private void run(String x) {
        Runtime.getRuntime().exec(x); // RUN named
    }

    @PostMapping("/named")
    public void named(@RequestBody List<String> cmds) {
        cmds.forEach(this::run);
    }

    @PostMapping("/a")
    public void a(@RequestBody List<String> cmds) {
        StringBuilder sb = new StringBuilder();
        for (String x : cmds) {
            sb.append(x).append(' ');
        }
        Runtime.getRuntime().exec(sb.toString()); // RUN a
    }

    @PostMapping("/b")
    public void b(@RequestParam String cmd) {
        Map<String, String> d = new HashMap<>();
        d.put("cmd", cmd);
        Runtime.getRuntime().exec(d.get("cmd")); // RUN b
    }

    @PostMapping("/c")
    public void c(@RequestParam String cmd) {
        Job job = new Job();
        job.setCmd(cmd);
        Runtime.getRuntime().exec(job.getCmd()); // RUN c
    }

    @PostMapping("/d")
    public void d(@RequestParam String cmd) {
        pool.submit(() -> {
            Runtime.getRuntime().exec(cmd); // RUN d
        });
    }

    @PostMapping("/e")
    public void e(@RequestParam String cmd) {
        new Thread(new Runnable() {
            public void run() {
                Runtime.getRuntime().exec(cmd); // RUN e
            }
        }).start();
    }

    @PostMapping("/f")
    public void f(@RequestBody List<String> cmds) {
        String all = cmds.stream().map(x -> "echo " + x).collect(Collectors.joining(";"));
        Runtime.getRuntime().exec(all); // RUN f
    }

    @PostMapping("/g")
    public void g(@RequestParam String cmd) {
        Job job = Job.builder().name("x").cmd(cmd).build();
        Runtime.getRuntime().exec(job.getCmd()); // RUN g
    }

    @PostMapping("/h")
    public void h(@RequestParam String cmd) {
        String[] args = {"sh", "-c", cmd};
        Runtime.getRuntime().exec(args); // RUN h
    }

    @PostMapping("/i")
    public void i(@RequestParam String cmd) {
        List<String> args = new ArrayList<>(List.of("sh", "-c"));
        args.add(cmd);
        Runtime.getRuntime().exec(args.toArray(new String[0])); // RUN i
    }

    @PostMapping("/j")
    public void j(@RequestParam String cmd) {
        new Runner(cmd).go();
    }

    @PostMapping("/k")
    public void k(@RequestParam String kind, @RequestParam String cmd) {
        String x = switch (kind) {
            case "a" -> cmd;
            default -> "ls";
        };
        Runtime.getRuntime().exec(x); // RUN k
    }

    @PostMapping("/l")
    public void l(@RequestBody List<String> cmds) {
        Iterator<String> it = cmds.iterator();
        while (it.hasNext()) {
            Runtime.getRuntime().exec(it.next()); // RUN l
        }
    }

    @PostMapping("/m")
    public void m(@RequestParam String cmd) {
        String x = Optional.ofNullable(cmd).map(String::trim).orElse("ls");
        Runtime.getRuntime().exec(x); // RUN m
    }

    static class Runner {
        private final String cmd;
        Runner(String cmd) { this.cmd = cmd; }
        void go() {
            Runtime.getRuntime().exec(cmd); // RUN j
        }
    }
}
''',
        "src/main/java/Job.java": r'''import lombok.*;

@Data
@Builder
public class Job {
    private String name;
    private String cmd;
}
''',
    },
    "f_go": {
        "go.mod": r'''module n

require github.com/gin-gonic/gin v1.9.0
''',
        "main.go": r'''package main

import (
	"os/exec"
	"strings"

	"github.com/gin-gonic/gin"
)

type Job struct {
	Cmd string
}

func (j *Job) Run() {
	exec.Command("sh", "-c", j.Cmd).Run() // RUN j
}

func D(c *gin.Context) {
	cmd := c.Query("cmd")
	go func() {
		exec.Command("sh", "-c", cmd).Run() // RUN d
	}()
}

func E(c *gin.Context) {
	cmd := c.Query("cmd")
	go func(x string) {
		exec.Command("sh", "-c", x).Run() // RUN e
	}(cmd)
}

func Aa(c *gin.Context) {
	var parts []string
	for _, x := range c.QueryArray("cmd") {
		parts = append(parts, x)
	}
	exec.Command("sh", "-c", strings.Join(parts, " ")).Run() // RUN a
}

func Bb(c *gin.Context) {
	d := map[string]string{}
	d["cmd"] = c.Query("cmd")
	exec.Command("sh", "-c", d["cmd"]).Run() // RUN b
}

func Cc(c *gin.Context) {
	j := Job{Cmd: c.Query("cmd")}
	exec.Command("sh", "-c", j.Cmd).Run() // RUN c
}

func Jj(c *gin.Context) {
	j := &Job{Cmd: c.Query("cmd")}
	j.Run()
}

func Ff(c *gin.Context) {
	ch := make(chan string, 1)
	ch <- c.Query("cmd")
	x := <-ch
	exec.Command("sh", "-c", x).Run() // RUN f
}

func Gg(c *gin.Context) {
	args := []string{"-c", c.Query("cmd")}
	exec.Command("sh", args...).Run() // RUN g
}

func Hh(c *gin.Context) {
	var cmd string
	if v, ok := c.GetQuery("cmd"); ok {
		cmd = v
	}
	exec.Command("sh", "-c", cmd).Run() // RUN h
}

func Ii(c *gin.Context) {
	var sb strings.Builder
	sb.WriteString("echo ")
	sb.WriteString(c.Query("cmd"))
	exec.Command("sh", "-c", sb.String()).Run() // RUN i
}

func run(x string) {
	exec.Command("sh", "-c", x).Run() // RUN go
}

func Kk(c *gin.Context) {
	go run(c.Query("cmd"))
}

func main() {
	r := gin.Default()
	r.GET("/d", D)
	r.GET("/e", E)
	r.GET("/a", Aa)
	r.GET("/b", Bb)
	r.GET("/c", Cc)
	r.GET("/j", Jj)
	r.GET("/f", Ff)
	r.GET("/g", Gg)
	r.GET("/h", Hh)
	r.GET("/i", Ii)
	r.GET("/k", Kk)
	r.Run()
}
''',
    },
    "f_cs": {
        "app.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "A.cs": r'''using System.Diagnostics;
using System.Linq;
using System.Text;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("[controller]")]
public class A : ControllerBase
{
    private void Run(string x)
    {
        Process.Start(x); // RUN named
    }

    [HttpPost("named")]
    public void Named([FromBody] List<string> cmds)
    {
        cmds.ForEach(Run);
    }

    [HttpPost("a")]
    public void Aa([FromBody] List<string> cmds)
    {
        var sb = new StringBuilder();
        foreach (var x in cmds) sb.Append(x);
        Process.Start(sb.ToString()); // RUN a
    }

    [HttpPost("b")]
    public void Bb([FromQuery] string cmd)
    {
        var d = new Dictionary<string, string>();
        d["cmd"] = cmd;
        Process.Start(d["cmd"]); // RUN b
    }

    [HttpPost("c")]
    public void Cc([FromQuery] string cmd)
    {
        var j = new Job { Cmd = cmd };
        Process.Start(j.Cmd); // RUN c
    }

    [HttpPost("d")]
    public void Dd([FromQuery] string cmd)
    {
        Task.Run(() =>
        {
            Process.Start(cmd); // RUN d
        });
    }

    [HttpPost("e")]
    public void Ee([FromQuery] string cmd)
    {
        var list = new List<string>();
        list.Add(cmd);
        Process.Start(list[0]); // RUN e
    }

    [HttpPost("f")]
    public void Ff([FromQuery] string kind, [FromQuery] string cmd)
    {
        var x = kind switch { "a" => cmd, _ => "ls" };
        Process.Start(x); // RUN f
    }

    [HttpPost("g")]
    public void Gg([FromBody] List<string> cmds)
    {
        var all = string.Join(";", cmds.Select(x => "echo " + x));
        Process.Start(all); // RUN g
    }

    [HttpPost("h")]
    public void Hh([FromQuery] string cmd)
    {
        new Runner(cmd).Go();
    }

    [HttpPost("i")]
    public void Ii([FromQuery] string cmd)
    {
        var (a, b) = (cmd, 1);
        Process.Start(a); // RUN i
    }
}

public class Runner
{
    private readonly string _cmd;
    public Runner(string cmd) { _cmd = cmd; }
    public void Go()
    {
        Process.Start(_cmd); // RUN h
    }
}

public class Job
{
    public string Cmd { get; set; }
}
''',
    },
    "f_php": {
        "composer.json": r'''{"require": {"laravel/framework": "^10"}}
''',
        "routes/web.php": r'''<?php
use App\Http\Controllers\JobController;
Route::post('/named', [JobController::class, 'named']);
Route::post('/a', [JobController::class, 'a']);
Route::post('/b', [JobController::class, 'b']);
Route::post('/c', [JobController::class, 'c']);
Route::post('/d', [JobController::class, 'd']);
Route::post('/e', [JobController::class, 'e']);
Route::post('/f', [JobController::class, 'f']);
Route::post('/g', [JobController::class, 'g']);
Route::post('/h', [JobController::class, 'h']);
Route::post('/i', [JobController::class, 'i']);
Route::post('/j', [JobController::class, 'j']);
Route::post('/k', [JobController::class, 'k']);
''',
        "app/Http/Controllers/JobController.php": r'''<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class JobController extends Controller
{
    public function run($x)
    {
        system($x); // RUN named
    }

    public function named(Request $request)
    {
        array_map([$this, 'run'], $request->input('cmds'));
    }

    public function a(Request $request)
    {
        $parts = [];
        foreach ($request->input('cmds') as $x) {
            $parts[] = $x;
        }
        system(implode(' ', $parts)); // RUN a
    }

    public function b(Request $request)
    {
        $d = [];
        $d['cmd'] = $request->input('cmd');
        system($d['cmd']); // RUN b
    }

    public function c(Request $request)
    {
        $o = ['cmd' => $request->input('cmd'), 'x' => 1];
        system($o['cmd']); // RUN c
    }

    public function d(Request $request)
    {
        $cmd = $request->input('cmd');
        DB::transaction(function () use ($cmd) {
            system($cmd); // RUN d
        });
    }

    public function e(Request $request)
    {
        $o = array_merge(self::DEFAULTS, $request->all());
        system($o['cmd']); // RUN e
    }

    public function f(Request $request)
    {
        extract($request->only('cmd'));
        system($cmd); // RUN f
    }

    public function g(Request $request)
    {
        [$a, $b] = $request->input('pair');
        system($b); // RUN g
    }

    public function h(Request $request)
    {
        $job = new Job($request->input('cmd'));
        $job->go();
    }

    public function i(Request $request)
    {
        $cmd = match ($request->input('kind')) {
            'a' => $request->input('cmd'),
            default => 'ls',
        };
        system($cmd); // RUN i
    }

    public function j(Request $request)
    {
        $s = 'echo ';
        $s .= $request->input('cmd');
        system($s); // RUN j
    }

    public function k(Request $request)
    {
        list('cmd' => $cmd) = $request->all();
        system($cmd); // RUN k
    }
}

class Job
{
    private $cmd;

    public function __construct($cmd)
    {
        $this->cmd = $cmd;
    }

    public function go()
    {
        system($this->cmd); // RUN h
    }
}
''',
    },
    "f_rb": {
        "Gemfile": r'''gem 'rails'
''',
        "config/routes.rb": r'''Rails.application.routes.draw do
  post "/named", to: "jobs#named"
  post "/a", to: "jobs#a"
  post "/b", to: "jobs#b"
  post "/c", to: "jobs#c"
  post "/d", to: "jobs#d"
  post "/e", to: "jobs#e"
  post "/f", to: "jobs#f"
  post "/g", to: "jobs#g"
  post "/h", to: "jobs#h"
  post "/i", to: "jobs#i"
end
''',
        "app/controllers/jobs_controller.rb": r'''class JobsController < ApplicationController
  def named
    params[:cmds].each(&method(:run))
  end

  def a
    parts = []
    params[:cmds].each { |x| parts << x }
    system(parts.join(" ")) # RUN a
  end

  def b
    d = {}
    d[:cmd] = params[:cmd]
    system(d[:cmd]) # RUN b
  end

  def c
    o = { cmd: params[:cmd], x: 1 }
    system(o[:cmd]) # RUN c
  end

  def d
    cmd = params[:cmd]
    ActiveRecord::Base.transaction do
      system(cmd) # RUN d
    end
  end

  def e
    o = DEFAULTS.merge(params.to_unsafe_h)
    system(o[:cmd]) # RUN e
  end

  def f
    a, b = params[:pair]
    system(b) # RUN f
  end

  def g
    Job.new(params[:cmd]).go
  end

  def h
    cmd = case params[:kind]
          when "a" then params[:cmd]
          else "ls"
          end
    system(cmd) # RUN h
  end

  def i
    @cmd = params[:cmd]
    go
  end

  private

  def go
    system(@cmd) # RUN i
  end

  def run(x)
    system(x) # RUN named
  end
end

class Job
  def initialize(cmd)
    @cmd = cmd
  end

  def go
    system(@cmd) # RUN g
  end
end
''',
    },
    "f_kt": {
        "build.gradle.kts": r'''plugins { kotlin("jvm") }
''',
        "src/A.kt": r'''import org.springframework.web.bind.annotation.*

data class Job(val name: String, val cmd: String)

@RestController
class A(private val pool: Pool) {
    fun run(x: String) {
        Runtime.getRuntime().exec(x) // RUN named
    }

    @PostMapping("/named")
    fun named(@RequestBody cmds: List<String>) {
        cmds.forEach(::run)
    }

    @PostMapping("/a")
    fun a(@RequestBody cmds: List<String>) {
        val parts = mutableListOf<String>()
        for (x in cmds) parts.add(x)
        Runtime.getRuntime().exec(parts.joinToString(" ")) // RUN a
    }

    @PostMapping("/b")
    fun b(@RequestParam cmd: String) {
        val d = mutableMapOf<String, String>()
        d["cmd"] = cmd
        Runtime.getRuntime().exec(d["cmd"]) // RUN b
    }

    @PostMapping("/c")
    fun c(@RequestParam cmd: String) {
        val j = Job("a", cmd)
        Runtime.getRuntime().exec(j.cmd) // RUN c
    }

    @PostMapping("/d")
    fun d(@RequestParam cmd: String) {
        pool.submit {
            Runtime.getRuntime().exec(cmd) // RUN d
        }
    }

    @PostMapping("/e")
    fun e(@RequestParam kind: String, @RequestParam cmd: String) {
        val x = when (kind) {
            "a" -> cmd
            else -> "ls"
        }
        Runtime.getRuntime().exec(x) // RUN e
    }

    @PostMapping("/f")
    fun f(@RequestParam cmd: String?) {
        val x = cmd ?: "ls"
        Runtime.getRuntime().exec("echo $x") // RUN f
    }

    @PostMapping("/g")
    fun g(@RequestParam cmd: String) {
        val (a, b) = Pair(cmd, 1)
        Runtime.getRuntime().exec(a) // RUN g
    }
}
''',
    },
    # 비슷하지만 다른 것: 다른 칸 · 다른 자리 · 새로 만든 묶음
    "n_js": {
        "package.json": r'''{"name":"a","dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require("express");
const { exec } = require("child_process");
const app = express();
const FIXED = ["ls", "id"];
app.post("/a", (req, res) => {
  const o = {};
  o.cmd = req.body.cmd;
  exec(JSON.stringify(o)); // RUN whole
});
app.post("/b", (req, res) => {
  const d = {};
  d["a"] = req.body.cmd;
  d["b"] = "ls";
  exec(d["b"]); // NOT keyb
  exec(d["a"]); // RUN keya
});
app.post("/c", (req, res) => {
  const o = { cmd: req.body.cmd, x: "ls" };
  exec(o.x); // NOT field
});
app.post("/d", async (req, res) => {
  const rows = await db.query("select cmd from jobs");
  const parts = [];
  rows.forEach((r) => parts.push(r.cmd));
  exec(parts.join(" ")); // NOT rows
});
app.post("/e", (req, res) => {
  req.body.items.forEach((x) => console.log(x));
  FIXED.forEach((x) => exec(x)); // NOT fixed
});
function run(x) {
  exec(x); // NOT later
}
app.post("/f", (req, res) => { setTimeout(run, 10, "ls"); });
app.post("/g", (req, res) => {
  for (const x of req.body.items) console.log(x);
  for (const x of FIXED) exec(x); // NOT again
});
app.post("/h", (req, res) => {
  const parts = [];
  req.body.cmds.forEach((x) => { parts.push(x); });
  exec(parts.join(" ")); // RUN pushed
});
app.post("/i", (req, res) => {
  let cmd;
  req.body.cmds.forEach((x) => { cmd = x; });
  exec(cmd); // RUN set
});
app.post("/j", (req, res) => {
  const cmd = "ls";
  req.body.cmds.forEach((x) => { const cmd = x; console.log(cmd); });
  exec(cmd); // NOT shadow
});
app.post("/k", (req, res) => {
  const d = {};
  for (const k of Object.keys(req.body)) d[k] = req.body[k];
  exec(d.cmd); // RUN copied
});
app.post("/l", (req, res) => {
  const n = req.body.items.length;
  const parts = [];
  for (let i = 0; i < n; i++) parts.push("ls");
  exec(parts.join(" ")); // NOT count
});
app.listen(1);
''',
    },
    "n_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import json
import os
import threading
from flask import Flask, request

app = Flask(__name__)
FIXED = ["ls", "id"]


@app.post("/a")
def a():
    o = {}
    o["cmd"] = request.json["cmd"]
    os.system(json.dumps(o))  # RUN whole


@app.post("/b")
def b():
    d = {}
    d["a"] = request.json["cmd"]
    d["b"] = "ls"
    os.system(d["b"])  # NOT keyb
    os.system(d["a"])  # RUN keya


@app.post("/c")
def c():
    o = {"cmd": request.json["cmd"], "x": "ls"}
    os.system(o["x"])  # NOT field


@app.post("/d")
def d():
    parts = []
    for r in db.execute("select cmd from jobs"):
        parts.append(r.cmd)
    os.system(" ".join(parts))  # NOT rows


@app.post("/e")
def e():
    for x in request.json["items"]:
        print(x)
    for x in FIXED:
        os.system(x)  # NOT again


def run(x):
    os.system(x)  # NOT later


@app.post("/f")
def f():
    threading.Thread(target=run, args=("ls",)).start()


@app.post("/g")
def g():
    for i, x in enumerate(FIXED):
        os.system(x)  # NOT fixed
    n = len(request.json["items"])


@app.post("/h")
def h():
    match request.json["kind"]:
        case "a":
            cmd = "ls"
        case _:
            cmd = "id"
    os.system(cmd)  # NOT kind


@app.post("/i")
def i():
    if (m := request.json.get("mode")):
        print(m)
    os.system("ls " + FIXED[0])  # NOT walrus
''',
    },
    "n_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/A.java": r'''import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class A {
    private static final List<String> FIXED = List.of("ls", "id");

    @PostMapping("/a")
    public void a(@RequestParam String cmd) {
        Map<String, String> d = new HashMap<>();
        d.put("a", cmd);
        d.put("b", "ls");
        String b = d.get("b");
        Runtime.getRuntime().exec(b); // NOT keyb
        String a = d.get("a");
        Runtime.getRuntime().exec(a); // RUN keya
    }

    @PostMapping("/b")
    public void b(@RequestBody List<String> cmds) {
        cmds.forEach(x -> System.out.println(x));
        FIXED.forEach(x -> Runtime.getRuntime().exec(x)); // NOT fixed
    }

    @PostMapping("/c")
    public void c(@RequestBody List<String> cmds) {
        for (String x : cmds) { System.out.println(x); }
        for (String x : FIXED) { Runtime.getRuntime().exec(x); } // NOT again
    }

    private void run(String x) {
        Runtime.getRuntime().exec(x); // NOT named
    }

    @PostMapping("/d")
    public void d(@RequestBody List<String> cmds) {
        FIXED.forEach(this::run);
    }

    @PostMapping("/e")
    public void e(@RequestParam String cmd) {
        new Runner("ls").go();
    }

    static class Runner {
        private final String cmd;
        Runner(String cmd) { this.cmd = cmd; }
        void go() {
            Runtime.getRuntime().exec(cmd); // NOT made
        }
    }
}
''',
    },
    "n_go": {
        "go.mod": r'''module n

require github.com/gin-gonic/gin v1.9.0
''',
        "main.go": r'''package main

import (
	"os/exec"

	"github.com/gin-gonic/gin"
)

var fixed = []string{"ls", "id"}

func A(c *gin.Context) {
	d := map[string]string{}
	d["a"] = c.Query("cmd")
	d["b"] = "ls"
	exec.Command("sh", "-c", d["b"]).Run() // NOT keyb
	exec.Command("sh", "-c", d["a"]).Run() // RUN keya
}

func B(c *gin.Context) {
	for _, x := range c.QueryArray("x") {
		println(x)
	}
	for _, x := range fixed {
		exec.Command("sh", "-c", x).Run() // NOT again
	}
}

func C(c *gin.Context) {
	for i := range c.QueryArray("x") {
		exec.Command("sh", "-c", fixed[i%2]).Run() // NOT index
	}
}

func D(c *gin.Context) {
	cmd := c.Query("cmd")
	println(cmd)
	go func(x string) {
		exec.Command("sh", "-c", x).Run() // NOT later
	}("ls")
}

func main() {
	r := gin.Default()
	r.GET("/a", A)
	r.GET("/b", B)
	r.GET("/c", C)
	r.GET("/d", D)
	r.Run()
}
''',
    },
    "n_cs": {
        "app.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "A.cs": r'''using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("[controller]")]
public class A : ControllerBase
{
    private static readonly List<string> Fixed = new List<string> { "ls", "id" };

    [HttpPost("a")]
    public void Aa([FromQuery] string cmd)
    {
        var d = new Dictionary<string, string>();
        d["a"] = cmd;
        d["b"] = "ls";
        Process.Start(d["b"]); // NOT keyb
        Process.Start(d["a"]); // RUN keya
    }

    [HttpPost("b")]
    public void Bb([FromBody] List<string> cmds)
    {
        foreach (var x in cmds) Console.WriteLine(x);
        foreach (var x in Fixed) Process.Start(x); // NOT again
    }

    [HttpPost("c")]
    public void Cc([FromQuery] string cmd)
    {
        var j = new Job { Cmd = "ls", Name = cmd };
        Process.Start(j.Cmd); // NOT field
    }

    private void Run(string x)
    {
        Process.Start(x); // NOT named
    }

    [HttpPost("d")]
    public void Dd([FromBody] List<string> cmds)
    {
        Fixed.ForEach(Run);
    }
}

public class Job
{
    public string Cmd { get; set; }
    public string Name { get; set; }
}
''',
    },
    "n_php": {
        "composer.json": r'''{"require": {"laravel/framework": "^10"}}
''',
        "routes/web.php": r'''<?php
use App\Http\Controllers\JobController;
Route::post('/a', [JobController::class, 'a']);
Route::post('/b', [JobController::class, 'b']);
Route::post('/c', [JobController::class, 'c']);
Route::post('/d', [JobController::class, 'd']);
''',
        "app/Http/Controllers/JobController.php": r'''<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class JobController extends Controller
{
    const FIXED = ['ls', 'id'];

    public function run($x)
    {
        system($x); // NOT named
    }

    public function a(Request $request)
    {
        $d = [];
        $d['a'] = $request->input('cmd');
        $d['b'] = 'ls';
        system($d['b']); // NOT keyb
        system($d['a']); // RUN keya
    }

    public function b(Request $request)
    {
        array_map([$this, 'run'], ['ls', 'id']);
        array_map(fn ($x) => logger($x), $request->input('cmds'));
    }

    public function c(Request $request)
    {
        foreach ($request->input('cmds') as $x) {
            logger($x);
        }
        foreach (self::FIXED as $x) {
            system($x); // NOT again
        }
    }

    public function d(Request $request)
    {
        [$a, $b] = [$request->input('cmd'), 'ls'];
        system($b); // NOT part
        system($a); // RUN parta
    }
}
''',
    },
    "n_rb": {
        "Gemfile": r'''gem 'rails'
''',
        "config/routes.rb": r'''Rails.application.routes.draw do
  post "/a", to: "jobs#a"
  post "/b", to: "jobs#b"
  post "/c", to: "jobs#c"
  post "/d", to: "jobs#d"
end
''',
        "app/controllers/jobs_controller.rb": r'''class JobsController < ApplicationController
  FIXED = %w[ls id].freeze

  def a
    d = {}
    d[:a] = params[:cmd]
    d[:b] = "ls"
    system(d[:b]) # NOT keyb
    system(d[:a]) # RUN keya
  end

  def b
    params[:cmds].each { |x| logger.info(x) }
    FIXED.each { |x| system(x) } # NOT again
  end

  def c
    FIXED.each(&method(:run))
  end

  def d
    a, b = params[:cmd], "ls"
    system(b) # NOT part
    system(a) # RUN parta
  end

  private

  def run(x)
    system(x) # NOT named
  end
end
''',
        "app/controllers/other_controller.rb": r'''class OtherController < ApplicationController
  def index
    run(params[:cmd])
  end

  private

  def run(x)
    logger.info(x)
  end
end
''',
    },
    "n_kt": {
        "build.gradle.kts": r'''plugins { kotlin("jvm") }
''',
        "src/A.kt": r'''import org.springframework.web.bind.annotation.*

val FIXED = listOf("ls", "id")

@RestController
class A {
    @PostMapping("/a")
    fun a(@RequestParam cmd: String) {
        val d = mutableMapOf<String, String>()
        d["a"] = cmd
        d["b"] = "ls"
        Runtime.getRuntime().exec(d["b"]) // NOT keyb
        Runtime.getRuntime().exec(d["a"]) // RUN keya
    }

    @PostMapping("/b")
    fun b(@RequestBody cmds: List<String>) {
        cmds.forEach { println(it) }
        FIXED.forEach { Runtime.getRuntime().exec(it) } // NOT fixed
    }

    @PostMapping("/c")
    fun c(@RequestBody cmds: List<String>) {
        for (x in cmds) println(x)
        for (x in FIXED) Runtime.getRuntime().exec(x) // NOT again
    }
}
''',
    },
    # 함수를 건너갈 때 쓰는 칸만 따라가는가: 객체 · 사전을 넘기고 받는 쪽이 한 칸이나 이름표만 쓴다
    "s_js": {
        "package.json": r'''{"name": "s-js", "dependencies": {"express": "^4.18.0"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();
app.use(express.json());

function runA(o) {
  exec(o.cmd); // RUN a
}
function runB(o) {
  exec(o.cmd); // NOT b
}
function runC(o) {
  exec(o.cmd); // NOT c
}
function runD(o) {
  exec(o.cmd); // RUN d
}
function runE({ cmd, note }) {
  console.log(note);
  exec(cmd); // NOT e
}
function runF({ cmd: line, note = 'x' }) {
  exec(line); // RUN f
}
function innerG(o) {
  exec(o.cmd); // NOT g
}
const outerG = (o) => innerG(o);
function innerH(o) {
  exec(o.cmd); // RUN h
}
function outerH(opts) {
  innerH(opts);
}
function runJ(o) {
  exec(o.cmd); // RUN j
}
function insK(data) {
  exec('x ' + Object.keys(data).join(',')); // NOT k
}
function insL(data) {
  exec('x ' + Object.keys(data).join(',')); // RUN l
}
function insM(data) {
  for (const k in data) {
    exec('x ' + k); // NOT m
  }
}
function insN(data) {
  for (const [k, v] of Object.entries(data)) {
    exec(v); // RUN n
  }
}
function insO(data) {
  for (const [k] of Object.entries(data)) {
    exec('x ' + k); // NOT o
  }
}
function insP(data) {
  exec('x ' + Object.keys(data).join(',')); // RUN p
}
function runQ(o) {
  return new Promise((ok) => {
    exec(o.cmd, ok); // NOT q
  });
}
function runR(o) {
  return new Promise((ok) => {
    exec(o.cmd, ok); // RUN r
  });
}
function runT(o) {
  exec(o.cmd); // RUN t
}
function runU(o, k) {
  exec(o[k]); // RUN u
}
function runV(o) {
  exec('echo ' + JSON.stringify(o)); // RUN v
}
class Runner {
  run(opts) {
    exec(opts.cmd); // NOT w
  }
}
function runX(o = {}) {
  const { cmd = 'ls' } = o;
  exec(cmd); // RUN x
}
function runY(o) {
  exec(o.opts.cmd); // NOT y
}
function runZ(o) {
  const all = { shell: 'sh', ...o };
  exec(all.cmd); // RUN z
}
function runAc(o) {
  Object.entries(o).forEach(([k, v]) => exec('x ' + k)); // NOT ac
}
function runAd(o) {
  Object.values(o).forEach((v) => exec(v)); // RUN ad
}
function runAe(o) {
  exec(build(o)); // RUN ae
}
function build(o) {
  return `x ${o.cmd}`;
}
class Task {
  constructor(opts) {
    this.cmd = opts.cmd;
  }
  start() {
    exec(this.cmd); // RUN af
  }
}
const later = { go(o) { exec(o.cmd); } }; // NOT aa
function runAb(rows) {
  rows.forEach((r) => exec(r.cmd)); // RUN ab
}

app.post('/a', (req, res) => { runA({ cmd: req.body.cmd, note: 'x' }); res.end(); });
app.post('/b', (req, res) => { runB({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/c', (req, res) => { const o = { cmd: 'ls' }; o.note = req.body.note; runC(o); res.end(); });
app.post('/d', (req, res) => { const o = { cmd: 'ls' }; o.cmd = req.body.cmd; runD(o); res.end(); });
app.post('/e', (req, res) => { runE({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/f', (req, res) => { runF({ cmd: req.body.cmd }); res.end(); });
app.post('/g', (req, res) => { outerG({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/h', (req, res) => { outerH({ cmd: req.body.cmd, note: 'x' }); res.end(); });
app.post('/j', (req, res) => { runJ({ cmd: 'ls', ...req.body }); res.end(); });
app.post('/k', (req, res) => { insK({ name: req.body.name }); res.end(); });
app.post('/l', (req, res) => { insL(req.body); res.end(); });
app.post('/m', (req, res) => { insM({ name: req.body.name }); res.end(); });
app.post('/n', (req, res) => { insN({ name: req.body.name }); res.end(); });
app.post('/o', (req, res) => { insO({ name: req.body.name }); res.end(); });
app.post('/p', (req, res) => { const d = {}; d[req.body.key] = 'v'; insP(d); res.end(); });
app.post('/q', (req, res) => { runQ({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/r', (req, res) => { runR({ cmd: req.body.cmd, note: 'x' }); res.end(); });
app.post('/t', (req, res) => { const o = { cmd: 'ls' }; Object.assign(o, req.body); runT(o); res.end(); });
app.post('/u', (req, res) => { runU({ cmd: 'ls', note: req.body.note }, 'note'); res.end(); });
app.post('/v', (req, res) => { runV({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/w', (req, res) => { new Runner().run({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/x', (req, res) => { runX({ cmd: req.body.cmd }); res.end(); });
app.post('/y', (req, res) => { runY({ opts: { cmd: 'ls' }, note: req.body.note }); res.end(); });
app.post('/z', (req, res) => { runZ({ cmd: req.body.cmd }); res.end(); });
app.post('/aa', (req, res) => { later.go({ cmd: 'ls', note: req.body.note }); res.end(); });
app.post('/ac', (req, res) => { runAc({ cmd: req.body.cmd }); res.end(); });
app.post('/ad', (req, res) => { runAd({ cmd: req.body.cmd }); res.end(); });
app.post('/ae', (req, res) => { runAe({ cmd: req.body.cmd }); res.end(); });
app.post('/af', (req, res) => { new Task({ cmd: req.body.cmd }).start(); res.end(); });
app.post('/ab', (req, res) => { runAb([{ cmd: req.body.cmd }]); res.end(); });
app.listen(3000);
''',
    },
    "s_py": {
        "requirements.txt": r'''flask==3.0
''',
        "app.py": r'''import os
from dataclasses import dataclass

from flask import Flask, request

app = Flask(__name__)


@dataclass
class Job:
    cmd: str
    note: str

    @property
    def full(self):
        return self.cmd + " " + self.note


def run_a(o):
    os.system(o["cmd"])  # RUN a


def run_b(o):
    os.system(o["cmd"])  # NOT b


def run_c(o):
    os.system(o.get("cmd"))  # NOT c


def run_d(o):
    os.system(o.get("cmd"))  # RUN d


def ins_e(data):
    os.system("x " + ",".join(data.keys()))  # NOT e


def ins_f(data):
    os.system("x " + ",".join(data.keys()))  # RUN f


def ins_g(data):
    for k in data:
        os.system("x " + k)  # NOT g


def ins_h(data):
    for k, v in data.items():
        os.system("x " + v)  # RUN h


def ins_i(data):
    for k, v in data.items():
        os.system("x " + k)  # NOT i


def run_j(**o):
    os.system(o["cmd"])  # RUN j


def run_k(**o):
    os.system(o["cmd"])  # NOT k


def run_l(job):
    os.system(job.cmd)  # NOT l


def run_m(job):
    os.system(job.cmd)  # RUN m


def each_n(rows):
    for r in rows:
        os.system(r)  # RUN n


def inner_o(o):
    os.system(o["cmd"])  # NOT o


def outer_o(opts):
    inner_o(opts)


def run_p(job):
    os.system(job.full)  # RUN p


def ins_q(data):
    os.system("x " + ",".join(data))  # RUN q


def run_r(o):
    os.system(str(o))  # RUN r


@app.post("/a")
def a():
    run_a({"cmd": request.args["q"], "note": "x"})
    return ""


@app.post("/b")
def b():
    run_b({"cmd": "ls", "note": request.args["q"]})
    return ""


@app.post("/c")
def c():
    o = {"cmd": "ls"}
    o["note"] = request.args["q"]
    run_c(o)
    return ""


@app.post("/d")
def d():
    o = {"cmd": "ls"}
    o.update(request.args)
    run_d(o)
    return ""


@app.post("/e")
def e():
    ins_e({"name": request.args["q"]})
    return ""


@app.post("/f")
def f():
    ins_f(request.get_json())
    return ""


@app.post("/g")
def g():
    ins_g({"name": request.args["q"]})
    return ""


@app.post("/h")
def h():
    ins_h({"name": request.args["q"]})
    return ""


@app.post("/i")
def i():
    ins_i({"name": request.args["q"]})
    return ""


@app.post("/j")
def j():
    run_j(cmd=request.args["q"])
    return ""


@app.post("/k")
def k():
    run_k(cmd="ls", note=request.args["q"])
    return ""


@app.post("/l")
def l():
    run_l(Job(cmd="ls", note=request.args["q"]))
    return ""


@app.post("/m")
def m():
    run_m(Job(cmd=request.args["q"], note="x"))
    return ""


@app.post("/n")
def n():
    each_n([request.args["q"], "ls"])
    return ""


@app.post("/o")
def o():
    outer_o({"cmd": "ls", "note": request.args["q"]})
    return ""


@app.post("/p")
def p():
    run_p(Job(cmd="ls", note=request.args["q"]))
    return ""


@app.post("/q")
def q():
    ins_q([request.args["q"], "b"])
    return ""


@app.post("/r")
def r():
    run_r({"cmd": "ls", "note": request.args["q"]})
    return ""
''',
    },
    "s_php": {
        "composer.json": r'''{"require": {"laravel/framework": "^10.0"}}
''',
        "routes/web.php": r'''<?php
use App\Http\Controllers\S;
Route::post('/a', [S::class, 'a']);
Route::post('/b', [S::class, 'b']);
Route::post('/c', [S::class, 'c']);
Route::post('/d', [S::class, 'd']);
Route::post('/e', [S::class, 'e']);
Route::post('/f', [S::class, 'f']);
Route::post('/g', [S::class, 'g']);
Route::post('/h', [S::class, 'h']);
Route::post('/i', [S::class, 'i']);
Route::post('/j', [S::class, 'j']);
Route::post('/k', [S::class, 'k']);
Route::post('/l', [S::class, 'l']);
''',
        "app/Http/Controllers/S.php": r'''<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class S extends Controller
{
    private function runA($o) { system($o['cmd']); } // RUN a
    private function runB($o) { system($o['cmd']); } // NOT b
    private function runC($o) { system($o['cmd']); } // NOT c
    private function runD($o) { system($o['cmd']); } // RUN d
    private function insE($data) { system("x " . implode(',', array_keys($data))); } // NOT e
    private function insF($data) { system("x " . implode(',', array_keys($data))); } // RUN f
    private function insG($data)
    {
        foreach ($data as $k => $v) {
            system("x $k"); // NOT g
        }
    }
    private function insH($data)
    {
        foreach ($data as $k => $v) {
            system("x $v"); // RUN h
        }
    }
    private function innerI($o) { system($o['cmd']); } // NOT i
    private function outerI($o) { return $this->innerI($o); }
    private function insJ($data) { system("x " . implode(',', array_keys($data))); } // RUN j
    private function insK($data)
    {
        foreach ($data as $v) {
            system($v); // RUN k
        }
    }
    private function runL($o) { system($o->cmd); } // NOT l

    public function a(Request $request) { $this->runA(['cmd' => $request->input('q'), 'note' => 'x']); }
    public function b(Request $request) { $this->runB(['cmd' => 'ls', 'note' => $request->input('q')]); }
    public function c(Request $request) { $o = ['cmd' => 'ls']; $o['note'] = $request->input('q'); $this->runC($o); }
    public function d(Request $request) { $o = array_merge(['cmd' => 'ls'], $request->all()); $this->runD($o); }
    public function e(Request $request) { $this->insE(['name' => $request->input('q')]); }
    public function f(Request $request) { $this->insF($request->all()); }
    public function g(Request $request) { $this->insG(['name' => $request->input('q')]); }
    public function h(Request $request) { $this->insH(['name' => $request->input('q')]); }
    public function i(Request $request) { $this->outerI(['cmd' => 'ls', 'note' => $request->input('q')]); }
    public function j(Request $request) { $o = []; $o[$request->input('k')] = 'v'; $this->insJ($o); }
    public function k(Request $request) { $this->insK([$request->input('q'), 'ls']); }
    public function l(Request $request) { $o = new \stdClass(); $o->cmd = 'ls'; $o->note = $request->input('q'); $this->runL($o); }
}
''',
    },
    "s_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/Opts.java": r'''public class Opts {
    private String cmd;
    private String note;
    public String getCmd() { return cmd; }
    public void setCmd(String cmd) { this.cmd = cmd; }
    public String getNote() { return note; }
    public void setNote(String note) { this.note = note; }
    public String getFull() { return cmd + " " + note; }
}
''',
        "src/main/java/S.java": r'''import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class S {
    private void runA(Opts o) throws Exception { Runtime.getRuntime().exec(o.getCmd()); } // RUN a
    private void runB(Opts o) throws Exception { Runtime.getRuntime().exec(o.getCmd()); } // NOT b
    private void runC(Opts o) throws Exception { Runtime.getRuntime().exec(o.getFull()); } // RUN c
    private void runD(Map<String, String> m) throws Exception { Runtime.getRuntime().exec(m.get("cmd")); } // NOT d
    private void runE(Map<String, String> m) throws Exception { Runtime.getRuntime().exec(m.get("cmd")); } // RUN e
    private void runF(Map<String, String> m) throws Exception { Runtime.getRuntime().exec("x " + String.join(",", m.keySet())); } // NOT f
    private void runG(Map<String, String> m) throws Exception {
        for (String k : m.keySet()) {
            Runtime.getRuntime().exec("x " + k); // RUN g
        }
    }
    private void innerH(Opts o) throws Exception { Runtime.getRuntime().exec(o.getCmd()); } // NOT h
    private void outerH(Opts opts) throws Exception { innerH(opts); }
    private void runI(Map<String, String> m) throws Exception {
        for (Map.Entry<String, String> e : m.entrySet()) {
            Runtime.getRuntime().exec(e.getValue()); // RUN i
        }
    }

    private void runJ(Map<String, String> m) throws Exception { Runtime.getRuntime().exec(m.get("cmd")); } // NOT j
    private void runK(Map<String, String> m) throws Exception { Runtime.getRuntime().exec(m.get("cmd")); } // RUN k
    private void runL(Map<String, String> m) { m.values().forEach(x -> Runtime.getRuntime().exec(x)); } // RUN l
    private void runM(Map<String, String> m) { m.forEach((k, v) -> Runtime.getRuntime().exec("x " + k)); } // NOT m
    private void runN(Map<String, String> m) { m.forEach((k, v) -> Runtime.getRuntime().exec("x " + v)); } // RUN n

    @PostMapping("/j") public void j(@RequestParam String q) throws Exception { runJ(Map.of("cmd", "ls", "note", q)); }
    @PostMapping("/k") public void k(@RequestParam String q) throws Exception { runK(Map.of("cmd", q)); }
    @PostMapping("/l") public void l(@RequestParam String q) throws Exception { runL(Map.of("cmd", q)); }
    @PostMapping("/m") public void m(@RequestParam String q) throws Exception { runM(Map.of("cmd", q)); }
    @PostMapping("/n") public void n(@RequestParam String q) throws Exception { runN(Map.of("cmd", q)); }
    @PostMapping("/a") public void a(@RequestParam String q) throws Exception { Opts o = new Opts(); o.setCmd(q); runA(o); }
    @PostMapping("/b") public void b(@RequestParam String q) throws Exception { Opts o = new Opts(); o.setCmd("ls"); o.setNote(q); runB(o); }
    @PostMapping("/c") public void c(@RequestParam String q) throws Exception { Opts o = new Opts(); o.setCmd("ls"); o.setNote(q); runC(o); }
    @PostMapping("/d") public void d(@RequestParam String q) throws Exception { Map<String, String> m = new HashMap<>(); m.put("cmd", "ls"); m.put("note", q); runD(m); }
    @PostMapping("/e") public void e(@RequestParam String q) throws Exception { Map<String, String> m = new HashMap<>(); m.put("cmd", q); runE(m); }
    @PostMapping("/f") public void f(@RequestParam String q) throws Exception { Map<String, String> m = new HashMap<>(); m.put("note", q); runF(m); }
    @PostMapping("/g") public void g(@RequestParam String q) throws Exception { Map<String, String> m = new HashMap<>(); m.put(q, "x"); runG(m); }
    @PostMapping("/h") public void h(@RequestParam String q) throws Exception { Opts o = new Opts(); o.setCmd("ls"); o.setNote(q); outerH(o); }
    @PostMapping("/i") public void i(@RequestParam String q) throws Exception { Map<String, String> m = new HashMap<>(); m.put("note", q); runI(m); }
}
''',
    },
    "s_go": {
        "go.mod": r'''module s

go 1.22
''',
        "main.go": r'''package main

import (
	"net/http"
	"os/exec"
	"strings"
)

type Opts struct {
	Cmd  string
	Note string
}

func runA(o Opts) {
	exec.Command("sh", "-c", o.Cmd).Run() // RUN a
}

func runB(o *Opts) {
	exec.Command("sh", "-c", o.Cmd).Run() // NOT b
}

func runC(m map[string]string) {
	exec.Command("sh", "-c", m["cmd"]).Run() // NOT c
}

func runD(m map[string]string) {
	exec.Command("sh", "-c", m["cmd"]).Run() // RUN d
}

func runE(m map[string]string) {
	for k := range m {
		exec.Command("sh", "-c", "x "+k).Run() // NOT e
	}
}

func runF(m map[string]string) {
	for _, v := range m {
		exec.Command("sh", "-c", v).Run() // RUN f
	}
}

func innerG(o Opts) {
	exec.Command("sh", "-c", o.Cmd).Run() // NOT g
}

func outerG(o Opts) {
	innerG(o)
}

func runH(rows []string) {
	exec.Command("sh", "-c", strings.Join(rows, " ")).Run() // RUN h
}

func runI(m map[string]string) {
	for k := range m {
		exec.Command("sh", "-c", "x "+k).Run() // RUN i
	}
}

func a(w http.ResponseWriter, r *http.Request) { runA(Opts{Cmd: r.URL.Query().Get("q"), Note: "x"}) }
func b(w http.ResponseWriter, r *http.Request) { runB(&Opts{Cmd: "ls", Note: r.URL.Query().Get("q")}) }
func c(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"cmd": "ls"}
	m["note"] = r.URL.Query().Get("q")
	runC(m)
}
func d(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{"cmd": "ls"}
	m["cmd"] = r.URL.Query().Get("q")
	runD(m)
}
func e(w http.ResponseWriter, r *http.Request) { runE(map[string]string{"name": r.URL.Query().Get("q")}) }
func f(w http.ResponseWriter, r *http.Request) { runF(map[string]string{"name": r.URL.Query().Get("q")}) }
func g(w http.ResponseWriter, r *http.Request) { outerG(Opts{Cmd: "ls", Note: r.URL.Query().Get("q")}) }
func h(w http.ResponseWriter, r *http.Request) { runH([]string{r.URL.Query().Get("q"), "x"}) }
func i(w http.ResponseWriter, r *http.Request) {
	m := map[string]string{}
	m[r.URL.Query().Get("k")] = "v"
	runI(m)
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
	http.ListenAndServe(":8000", nil)
}
''',
    },
    "s_cs": {
        "s.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "SController.cs": r'''using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class Opts
{
    public string Cmd { get; set; }
    public string Note { get; set; }
    public string Full { get { return Cmd + " " + Note; } }
}

[ApiController]
[Route("s")]
public class SController : ControllerBase
{
    private void RunA(Opts o) { Process.Start(o.Cmd); } // RUN a
    private void RunB(Opts o) { Process.Start(o.Cmd); } // NOT b
    private void RunC(Opts o) { Process.Start(o.Full); } // RUN c
    private void RunD(Dictionary<string, string> m) { Process.Start(m["cmd"]); } // NOT d
    private void RunE(Dictionary<string, string> m) { Process.Start(m["cmd"]); } // RUN e
    private void RunF(Dictionary<string, string> m) { Process.Start("x " + string.Join(",", m.Keys)); } // NOT f
    private void RunG(Dictionary<string, string> m)
    {
        foreach (var v in m.Values)
        {
            Process.Start(v); // RUN g
        }
    }
    private void InnerH(Opts o) { Process.Start(o.Cmd); } // NOT h
    private void OuterH(Opts opts) { InnerH(opts); }

    private void RunI(Dictionary<string, string> m) { Process.Start(m["cmd"]); } // NOT i
    private void RunJ(Dictionary<string, string> m) { Process.Start(m["cmd"]); } // RUN j
    private void RunK(Dictionary<string, string> m) { Process.Start("x " + string.Join(",", m.Keys)); } // NOT k
    private void RunL(Opts o) { Process.Start(o.Full); } // RUN l

    [HttpPost("i")] public void I(string q) { RunI(new Dictionary<string, string> { ["cmd"] = "ls", ["note"] = q }); }
    [HttpPost("j")] public void J(string q) { RunJ(new Dictionary<string, string> { { "cmd", q }, { "note", "x" } }); }
    [HttpPost("k")] public void K(string q) { RunK(new Dictionary<string, string> { { "cmd", q } }); }
    [HttpPost("l")] public void L(string q) { var o = new Opts(); o.Cmd = "ls"; o.Note = q; RunL(o); }
    [HttpPost("a")] public void A(string q) { RunA(new Opts { Cmd = q, Note = "x" }); }
    [HttpPost("b")] public void B(string q) { RunB(new Opts { Cmd = "ls", Note = q }); }
    [HttpPost("c")] public void C(string q) { RunC(new Opts { Cmd = "ls", Note = q }); }
    [HttpPost("d")] public void D(string q) { var m = new Dictionary<string, string>(); m["cmd"] = "ls"; m["note"] = q; RunD(m); }
    [HttpPost("e")] public void E(string q) { var m = new Dictionary<string, string>(); m["cmd"] = q; RunE(m); }
    [HttpPost("f")] public void F(string q) { var m = new Dictionary<string, string>(); m["note"] = q; RunF(m); }
    [HttpPost("g")] public void G(string q) { var m = new Dictionary<string, string>(); m["note"] = q; RunG(m); }
    [HttpPost("h")] public void H(string q) { OuterH(new Opts { Cmd = "ls", Note = q }); }
}
''',
    },
    "s_rb": {
        "Gemfile": r'''source 'https://rubygems.org'
gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

def run_a(o)
  system(o[:cmd]) # RUN a
end

def run_b(o)
  system(o[:cmd]) # NOT b
end

def run_c(o)
  system(o[:cmd]) # NOT c
end

def run_d(o)
  system(o[:cmd]) # RUN d
end

def ins_e(h)
  system("x " + h.keys.join(',')) # NOT e
end

def ins_f(h)
  system("x " + h.keys.join(',')) # RUN f
end

def run_g(cmd:, note:)
  system(cmd) # NOT g
end

def run_h(cmd:, note:)
  system(cmd) # RUN h
end

def inner_i(o)
  system(o[:cmd]) # NOT i
end

def outer_i(o)
  inner_i(o)
end

post '/a' do
  run_a({ cmd: params[:q], note: 'x' })
end
post '/b' do
  run_b({ cmd: 'ls', note: params[:q] })
end
post '/c' do
  o = { cmd: 'ls' }
  o[:note] = params[:q]
  run_c(o)
end
post '/d' do
  run_d({ cmd: 'ls' }.merge(params))
end
post '/e' do
  ins_e({ name: params[:q] })
end
post '/f' do
  ins_f(params)
end
post '/g' do
  run_g(cmd: 'ls', note: params[:q])
end
post '/h' do
  run_h(cmd: params[:q], note: 'x')
end
post '/i' do
  outer_i({ cmd: 'ls', note: params[:q] })
end
''',
    },
    "s_kt": {
        "build.gradle.kts": r'''plugins { kotlin("jvm") }
''',
        "src/S.kt": r'''import org.springframework.web.bind.annotation.*

data class Opts(val cmd: String, val note: String)

@RestController
class S {
    private fun runA(o: Opts) { Runtime.getRuntime().exec(o.cmd) } // RUN a
    private fun runB(o: Opts) { Runtime.getRuntime().exec(o.cmd) } // NOT b
    private fun runC(m: Map<String, String>) { Runtime.getRuntime().exec(m["cmd"]) } // NOT c
    private fun runD(m: Map<String, String>) { Runtime.getRuntime().exec(m["cmd"]) } // RUN d
    private fun runE(m: Map<String, String>) { Runtime.getRuntime().exec("x " + m.keys.joinToString(",")) } // NOT e
    private fun runF(m: Map<String, String>) {
        for ((k, v) in m) {
            Runtime.getRuntime().exec(v) // RUN f
        }
    }
    private fun runG(m: Map<String, String>) {
        for ((k, v) in m) {
            Runtime.getRuntime().exec("x " + k) // NOT g
        }
    }

    private fun runH(m: Map<String, String>) { Runtime.getRuntime().exec(m["cmd"]) } // NOT h
    private fun runI(m: Map<String, String>) { Runtime.getRuntime().exec(m["cmd"]) } // RUN i
    private fun runJ(m: Map<String, String>) { m.values.forEach { Runtime.getRuntime().exec(it) } } // RUN j

    @PostMapping("/h") fun h(@RequestParam q: String) { runH(mapOf("cmd" to "ls", "note" to q)) }
    @PostMapping("/i") fun i(@RequestParam q: String) { runI(mapOf("cmd" to q, "note" to "x")) }
    @PostMapping("/j") fun j(@RequestParam q: String) { runJ(mapOf("cmd" to q)) }
    @PostMapping("/a") fun a(@RequestParam q: String) { runA(Opts(cmd = q, note = "x")) }
    @PostMapping("/b") fun b(@RequestParam q: String) { runB(Opts(cmd = "ls", note = q)) }
    @PostMapping("/c") fun c(@RequestParam q: String) { val m = mutableMapOf<String, String>(); m["cmd"] = "ls"; m["note"] = q; runC(m) }
    @PostMapping("/d") fun d(@RequestParam q: String) { val m = mutableMapOf<String, String>(); m["cmd"] = q; runD(m) }
    @PostMapping("/e") fun e(@RequestParam q: String) { val m = mutableMapOf<String, String>(); m["note"] = q; runE(m) }
    @PostMapping("/f") fun f(@RequestParam q: String) { val m = mutableMapOf<String, String>(); m["note"] = q; runF(m) }
    @PostMapping("/g") fun g(@RequestParam q: String) { val m = mutableMapOf<String, String>(); m["note"] = q; runG(m) }
}
''',
    },
    # 객체를 만들 때 생성자 안에서 쓴다
    "k_js": {
        "package.json": r'''{"dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();

class A { constructor(q) { exec('x ' + q); } } // RUN a
class B { constructor(q) { exec('x ' + q); } } // NOT b
class C { constructor(q) { this.go(q); } go(v) { exec('x ' + v); } } // RUN c
class D { constructor(q, w) { this.q = q; exec('x ' + w); } } // NOT d
class E0 { constructor(q) { exec('x ' + q); } } // RUN e
class E extends E0 {}
class F0 { constructor(q) { exec('x ' + q); } } // RUN f
class F extends F0 { constructor(q) { super(q); } }
class H { constructor(n) { exec('x ' + n); } } // NOT h
class I { constructor(o) { exec('x ' + o.cmd); } } // RUN i
class J { constructor(o) { exec('x ' + o.cmd); } } // NOT j

app.get('/a', (req, res) => { new A(req.query.q); res.end(); });
app.get('/b', (req, res) => { new B('ls'); res.end(req.query.q.length); });
app.get('/c', (req, res) => { new C(req.query.q); res.end(); });
app.get('/d', (req, res) => { new D(req.query.q, 'ls'); res.end(); });
app.get('/e', (req, res) => { const e = new E(req.query.q); res.end(); });
app.get('/f', (req, res) => { const f = new F(req.query.q); res.end(); });
app.get('/h', (req, res) => { new H(parseInt(req.query.q)); res.end(); });
app.get('/i', (req, res) => { new I({ cmd: req.query.q, note: 'x' }); res.end(); });
app.get('/j', (req, res) => { new J({ cmd: 'ls', note: req.query.q }); res.end(); });
''',
    },
    "k_py": {
        "requirements.txt": r'''flask
''',
        "jobs.py": r'''import os


class K:
    def __init__(self, q):
        os.system('x ' + q)  # RUN k
''',
        "app.py": r'''import os
import jobs
from flask import Flask, request

app = Flask(__name__)


class A:
    def __init__(self, q):
        os.system('x ' + q)  # RUN a


class B:
    def __init__(self, q):
        os.system('x ' + q)  # NOT b


class C:
    def __init__(self, q):
        self.go(q)

    def go(self, v):
        os.system('x ' + v)  # RUN c


class D:
    def __init__(self, q, w):
        self.q = q
        os.system('x ' + w)  # NOT d


class E0:
    def __init__(self, q):
        os.system('x ' + q)  # RUN e


class E(E0):
    pass


class F0:
    def __init__(self, q):
        os.system('x ' + q)  # RUN f


class F(F0):
    def __init__(self, q):
        super().__init__(q)


class H:
    def __init__(self, n):
        os.system('x ' + str(n))  # NOT h


class I:
    def __init__(self, cmd, note=''):
        os.system('x ' + cmd)  # RUN i


class J:
    def __init__(self, cmd, note=''):
        os.system('x ' + cmd)  # NOT j


@app.get('/a')
def a():
    A(request.args['q'])
    return ''


@app.get('/b')
def b():
    B('ls')
    return str(len(request.args['q']))


@app.get('/c')
def c():
    C(request.args['q'])
    return ''


@app.get('/d')
def d():
    D(request.args['q'], 'ls')
    return ''


@app.get('/e')
def e():
    x = E(request.args['q'])
    return ''


@app.get('/f')
def f():
    x = F(request.args['q'])
    return ''


@app.get('/h')
def h():
    H(int(request.args['q']))
    return ''


@app.get('/i')
def i():
    I(note='x', cmd=request.args['q'])
    return ''


@app.get('/j')
def j():
    J(note=request.args['q'], cmd='ls')
    return ''


@app.get('/k')
def k():
    jobs.K(request.args['q'])
    return ''
''',
    },
    "k_php": {
        "a.php": r'''<?php
class A { function __construct($q) { system('x ' . $q); } } // RUN a
class B { function __construct($q) { system('x ' . $q); } } // NOT b
class C { function __construct($q) { $this->go($q); } function go($v) { system('x ' . $v); } } // RUN c
class D { function __construct($q, $w) { $this->q = $q; system('x ' . $w); } } // NOT d
class E0 { function __construct($q) { system('x ' . $q); } } // RUN e
class E extends E0 {}
class F0 { function __construct($q) { system('x ' . $q); } } // RUN f
class F extends F0 { function __construct($q) { parent::__construct($q); } }
class H { function __construct($n) { system('x ' . $n); } } // NOT h
new A($_GET['q']);
new B('ls');
new C($_GET['q']);
new D($_GET['q'], 'ls');
$e = new E($_GET['q']);
$f = new F($_GET['q']);
new H((int)$_GET['q']);
''',
    },
    "k_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/C.java": r'''import org.springframework.web.bind.annotation.*;

@RestController
public class C {
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception { new Ja(q); }
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception { new Jb("ls"); }
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception { new Jc(q); }
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { new Jd(q, "ls"); }
    @GetMapping("/e") public void e(@RequestParam String q) throws Exception { Je x = new Je(q); }
    @GetMapping("/f") public void f(@RequestParam String q) throws Exception { Jf x = new Jf(q); }
    @GetMapping("/h") public void h(@RequestParam String q) throws Exception { new Jh(Integer.parseInt(q)); }
    @GetMapping("/i") public void i(@RequestParam String q) throws Exception { new Ji(q); }
}

class Ja { Ja(String q) throws Exception { Runtime.getRuntime().exec("x " + q); } } // RUN a
class Jb { Jb(String q) throws Exception { Runtime.getRuntime().exec("x " + q); } } // NOT b
class Jc { Jc(String q) throws Exception { go(q); } void go(String v) throws Exception { Runtime.getRuntime().exec("x " + v); } } // RUN c
class Jd { String q; Jd(String q, String w) throws Exception { this.q = q; Runtime.getRuntime().exec("x " + w); } } // NOT d
class Je { Je(String q) throws Exception { this(q, 1); }
    Je(String q, int n) throws Exception { Runtime.getRuntime().exec("x " + q); } } // RUN e
class Jf0 { Jf0(String q) throws Exception { Runtime.getRuntime().exec("x " + q); } } // RUN f
class Jf extends Jf0 { Jf(String q) throws Exception { super(q); } }
class Jh { Jh(int n) throws Exception { Runtime.getRuntime().exec("x " + n); } } // NOT h
class Ji { Ji(Object q) throws Exception { Runtime.getRuntime().exec("x " + q); } } // RUN i
''',
    },
    "k_cs": {
        "k.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "CController.cs": r'''using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("c")]
public class CController : ControllerBase
{
    [HttpGet("a")] public void A(string q) { new Ja(q); }
    [HttpGet("b")] public void B(string q) { new Jb("ls"); }
    [HttpGet("c")] public void C(string q) { new Jc(q); }
    [HttpGet("d")] public void D(string q) { new Jd(q, "ls"); }
    [HttpGet("e")] public void E(string q) { var x = new Je(q); }
    [HttpGet("f")] public void F(string q) { var x = new Jf(q); }
    [HttpGet("h")] public void H(string q) { new Jh(int.Parse(q)); }
}

public class Ja { public Ja(string q) { Process.Start("x " + q); } } // RUN a
public class Jb { public Jb(string q) { Process.Start("x " + q); } } // NOT b
public class Jc { public Jc(string q) { Go(q); } void Go(string v) { Process.Start("x " + v); } } // RUN c
public class Jd { string q; public Jd(string q, string w) { this.q = q; Process.Start("x " + w); } } // NOT d
public class Je { public Je(string q) : this(q, 1) { }
    public Je(string q, int n) { Process.Start("x " + q); } } // RUN e
public class Jf0 { public Jf0(string q) { Process.Start("x " + q); } } // RUN f
public class Jf : Jf0 { public Jf(string q) : base(q) { } }
public class Jh { public Jh(int n) { Process.Start("x " + n); } } // NOT h
''',
    },
    "k_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

class A
  def initialize(q)
    system("x #{q}") # RUN a
  end
end

class B
  def initialize(q)
    system("x #{q}") # NOT b
  end
end

class C
  def initialize(q)
    go(q)
  end

  def go(v)
    system("x #{v}") # RUN c
  end
end

class D
  def initialize(q, w)
    @q = q
    system("x #{w}") # NOT d
  end
end

class E0
  def initialize(q)
    system("x #{q}") # RUN e
  end
end

class E < E0
end

class F0
  def initialize(q)
    system("x #{q}") # RUN f
  end
end

class F < F0
  def initialize(q)
    super(q)
  end
end

class H
  def initialize(n)
    system("x #{n}") # NOT h
  end
end

get '/a' do
  A.new(params[:q])
end

get '/b' do
  B.new('ls')
end

get '/c' do
  C.new(params[:q])
end

get '/d' do
  D.new(params[:q], 'ls')
end

get '/e' do
  E.new(params[:q])
end

get '/f' do
  F.new(params[:q])
end

get '/h' do
  H.new(params[:q].to_i)
end
''',
    },
    "k_kt": {
        "build.gradle.kts": r'''
''',
        "src/C.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class C {
    @GetMapping("/a") fun a(@RequestParam q: String) { Ja(q) }
    @GetMapping("/b") fun b(@RequestParam q: String) { Jb("ls") }
    @GetMapping("/c") fun c(@RequestParam q: String) { Jc(q) }
    @GetMapping("/d") fun d(@RequestParam q: String) { Jd(q, "ls") }
    @GetMapping("/e") fun e(@RequestParam q: String) { val x = Je(q) }
    @GetMapping("/f") fun f(@RequestParam q: String) { val x = Jf(q) }
    @GetMapping("/h") fun h(@RequestParam q: String) { Jh(q.toInt()) }
    @GetMapping("/i") fun i(@RequestParam q: String) { Ji(q).go() }
    @GetMapping("/j") fun j(@RequestParam q: String) { Jj("ls", q).go() }
    @GetMapping("/k") fun k(@RequestParam q: String) { Jk(q).go() }
    @GetMapping("/l") fun l(@RequestParam q: String) { Jl(cmd = q, note = "x").go() }
    @GetMapping("/m") fun m(@RequestParam q: String) { Jm(q) }
}

class Ja(q: String) { init { Runtime.getRuntime().exec("x " + q) } } // RUN a
class Jb(q: String) { init { Runtime.getRuntime().exec("x " + q) } } // NOT b
class Jc(q: String) { init { go(q) } fun go(v: String) { Runtime.getRuntime().exec("x " + v) } } // RUN c
class Jd(private val q: String, w: String) { init { Runtime.getRuntime().exec("x " + w) } } // NOT d
class Je(q: String, n: Int) { constructor(q: String) : this(q, 1) { Runtime.getRuntime().exec("x " + q) } } // RUN e
open class Jf0(q: String) { init { Runtime.getRuntime().exec("x " + q) } } // RUN f
class Jf(q: String) : Jf0(q)
class Jh(n: Int) { init { Runtime.getRuntime().exec("x " + n) } } // NOT h
class Ji(private val v: String) { fun go() { Runtime.getRuntime().exec("x " + v) } } // RUN i
class Jj(private val v: String, private val w: String) { fun go() { Runtime.getRuntime().exec("x " + v) } } // NOT j
class Jk(q: String) { private val v: String; init { v = q.trim() }
    fun go() { Runtime.getRuntime().exec("x " + v) } } // RUN k
data class Jl(val note: String = "", val cmd: String = "ls") { fun go() { Runtime.getRuntime().exec("x " + cmd) } } // RUN l
class Jm(q: String) { private val p = Runtime.getRuntime().exec("x " + q) } // RUN m
''',
    },
    # 짧게 적은 생성자: 받는 자리에서 바로 필드가 된다
    "m_ts": {
        "package.json": r'''{"dependencies":{"express":"4"}}
''',
        "app.ts": r'''import express, { Request, Response } from 'express';
import { exec } from 'child_process';
const app = express();

class Ja { constructor(private readonly cmd: string) {} go() { exec('x ' + this.cmd); } } // RUN a
class Jb { constructor(private cmd: string, public note: string) {} go() { exec('x ' + this.cmd); } } // NOT b
class Jc { constructor(private n: number) {} go() { exec('x ' + this.n); } } // NOT c
class Jd { private v = ''; set(q: string) { this.v = q; } go() { exec('x ' + this.v); } } // RUN d

app.get('/a', (req: Request, res: Response) => { new Ja(String(req.query.q)).go(); res.end(); });
app.get('/b', (req: Request, res: Response) => { new Jb('ls', String(req.query.q)).go(); res.end(); });
app.get('/c', (req: Request, res: Response) => { new Jc(Number(req.query.q)).go(); res.end(); });
app.get('/d', (req: Request, res: Response) => { const j = new Jd(); j.set(String(req.query.q)); j.go(); res.end(); });
''',
    },
    "m_php": {
        "a.php": r'''<?php
class Ja { public function __construct(private string $cmd) {} function go() { system('x ' . $this->cmd); } } // RUN a
class Jb { public function __construct(private string $cmd, public string $note) {} function go() { system('x ' . $this->cmd); } } // NOT b
class Jc { public function __construct(private int $n) {} function go() { system('x ' . $this->n); } } // NOT c
(new Ja($_GET['q']))->go();
(new Jb('ls', $_GET['q']))->go();
(new Jc((int)$_GET['q']))->go();
''',
    },
    "m_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from dataclasses import dataclass
from flask import Flask, request

app = Flask(__name__)


@dataclass
class Ja:
    cmd: str

    def go(self):
        os.system('x ' + self.cmd)  # RUN a


@dataclass
class Jb:
    cmd: str
    note: str = ''

    def go(self):
        os.system('x ' + self.cmd)  # NOT b


@app.get('/a')
def a():
    Ja(request.args['q']).go()
    return ''


@app.get('/b')
def b():
    Jb('ls', request.args['q']).go()
    return ''


@app.get('/c')
def c():
    Jb(note='x', cmd=request.args['q'])
    return ''
''',
    },
    "m_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/C.java": r'''import lombok.AllArgsConstructor;
import org.springframework.web.bind.annotation.*;

@RestController
public class C {
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception { new Ja(q).go(); }
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception { new Jb("ls", q).go(); }
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception { new Jc(Integer.parseInt(q)).go(); }
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception { Jd j = new Jd(q); j.go(); }
    @GetMapping("/e") public void e(@RequestParam String q) throws Exception { Je j = new Je(); j.setCmd(q); j.go(); }
}

record Ja(String cmd) { void go() throws Exception { Runtime.getRuntime().exec("x " + cmd); } } // RUN a
record Jb(String cmd, String note) { void go() throws Exception { Runtime.getRuntime().exec("x " + cmd); } } // NOT b
record Jc(int n) { void go() throws Exception { Runtime.getRuntime().exec("x " + n); } } // NOT c
@AllArgsConstructor
class Jd { private String cmd; void go() throws Exception { Runtime.getRuntime().exec("x " + cmd); } } // RUN d
class Je { private String cmd; void setCmd(String c) { cmd = c; } void go() throws Exception { Runtime.getRuntime().exec("x " + cmd); } } // RUN e
''',
    },
    "m_cs": {
        "k.csproj": r'''<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "CController.cs": r'''using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("c")]
public class CController : ControllerBase
{
    [HttpGet("a")] public void A(string q) { new Ja(q).Go(); }
    [HttpGet("b")] public void B(string q) { new Jb("ls", q).Go(); }
    [HttpGet("c")] public void C(string q) { new Jc(int.Parse(q)).Go(); }
    [HttpGet("d")] public void D(string q) { new Jd(q).Go(); }
    [HttpGet("e")] public void E(string q) { var j = new Je { Cmd = q }; j.Go(); }
    [HttpGet("f")] public void F(string q) { var j = new Jf { Cmd = "ls", Note = q }; j.Go(); }
}

public class Ja(string cmd) { public void Go() { Process.Start("x " + cmd); } } // RUN a
public class Jb(string cmd, string note) { public void Go() { Process.Start("x " + cmd); } } // NOT b
public class Jc(int n) { public void Go() { Process.Start("x " + n); } } // NOT c
public record Jd(string Cmd) { public void Go() { Process.Start("x " + Cmd); } } // RUN d
public class Je { public string Cmd { get; set; } public void Go() { Process.Start("x " + Cmd); } } // RUN e
public class Jf { public string Cmd { get; set; } public string Note { get; set; } public void Go() { Process.Start("x " + Cmd); } } // NOT f
''',
    },
    "m_rb": {
        "Gemfile": r'''gem 'sinatra'
''',
        "app.rb": r'''require 'sinatra'

class Ja
  attr_reader :cmd

  def initialize(cmd)
    @cmd = cmd
  end

  def go
    system("x #{cmd}") # RUN a
  end

  def stop
    system("x #{@cmd}") # RUN b
  end
end

class Jc
  def initialize(n)
    @n = n.to_i
  end

  def go
    system("x #{@n}") # NOT c
  end
end

get '/a' do
  Ja.new(params[:q]).go
end

get '/b' do
  j = Ja.new(params[:q])
  j.stop
end

get '/c' do
  Jc.new(params[:q]).go
end
''',
    },
    # 객체에 담아 두었다 쓴다: 담은 칸과 쓰는 칸이 다른 것 · 고정값만 담은 것
    "o_java": {
        "pom.xml": r'''<project></project>
''',
        "src/main/java/Job.java": r'''public class Job {
    private String cmd = "ls";
    private String note;
    public Job() { }
    public Job(String cmd) {
        this.cmd = cmd;
    }
    public void setCmd(String c) { this.cmd = c; }
    public void setNote(String n) { this.note = n; }
    public void run() throws Exception {
        Runtime.getRuntime().exec("x " + cmd); // RUN a
    }
}
''',
        "src/main/java/Safe.java": r'''public class Safe {
    private String cmd;
    private String note;
    public Safe(String cmd, String note) {
        this.cmd = cmd;
        this.note = note;
    }
    public String getNote() { return note; }
    public void run() throws Exception {
        Runtime.getRuntime().exec("x " + cmd); // NOT b
    }
}
''',
        "src/main/java/Tool.java": r'''public class Tool {
    private final String base;
    public Tool(String base) {
        this.base = base;
    }
    public void run(String q) throws Exception {
        Runtime.getRuntime().exec("x " + base); // NOT c
    }
    public void both(String q) throws Exception {
        Runtime.getRuntime().exec(base + q); // RUN d
    }
}
''',
        "src/main/java/C.java": r'''import org.springframework.web.bind.annotation.*;

@RestController
public class C {
    private final Tool tool = new Tool("/opt");
    @GetMapping("/a") public void a(@RequestParam String q) throws Exception {
        Job j = new Job();
        j.setCmd(q);
        j.run();
    }
    @GetMapping("/b") public void b(@RequestParam String q) throws Exception {
        Safe s = new Safe("ls", q);
        s.run();
    }
    @GetMapping("/c") public void c(@RequestParam String q) throws Exception {
        new Tool("/opt").run(q);
    }
    @GetMapping("/d") public void d(@RequestParam String q) throws Exception {
        new Tool("/opt").both(q);
    }
}
''',
    },
    "o_js": {
        "package.json": r'''{"dependencies":{"express":"4"}}
''',
        "app.js": r'''const express = require('express');
const { exec } = require('child_process');
const app = express();

class Job {
  constructor(cmd) { this.cmd = cmd; }
  run() { exec('x ' + this.cmd); } // RUN a
}
class Safe {
  constructor(cmd, note) { this.cmd = cmd; this.note = note; }
  run() { exec('x ' + this.cmd); } // NOT b
}
class Late {
  setCmd(c) { this.cmd = c; }
  setNote(n) { this.note = n; }
  run() { exec('x ' + this.cmd); } // RUN c
}

app.get('/a', (req, res) => { const j = new Job(req.query.q); j.run(); res.end(); });
app.get('/b', (req, res) => { const s = new Safe('ls', req.query.q); s.run(); res.end(); });
app.get('/c', (req, res) => { const l = new Late(); l.setCmd(req.query.q); l.run(); res.end(); });
''',
    },
    "o_py": {
        "requirements.txt": r'''flask
''',
        "app.py": r'''import os
from flask import Flask, request

app = Flask(__name__)


class Job:
    def __init__(self, cmd):
        self.cmd = cmd

    def run(self):
        os.system('x ' + self.cmd)  # RUN a


class Safe:
    def __init__(self, cmd, note):
        self.cmd = cmd
        self.note = note

    def run(self):
        os.system('x ' + self.cmd)  # NOT b


class Late:
    def set_cmd(self, c):
        self.cmd = c

    def run(self):
        os.system('x ' + self.cmd)  # RUN c


class Kw:
    def __init__(self, cmd='ls', note=''):
        self.cmd = cmd
        self.note = note

    def run(self):
        os.system('x ' + self.cmd)  # NOT d


@app.get('/a')
def a():
    j = Job(request.args['q'])
    j.run()
    return ''


@app.get('/b')
def b():
    s = Safe('ls', request.args['q'])
    s.run()
    return ''


@app.get('/c')
def c():
    x = Late()
    x.set_cmd(request.args['q'])
    x.run()
    return ''


@app.get('/d')
def d():
    x = Kw(note=request.args['q'], cmd='ls')
    x.run()
    return ''
''',
    },
    "o_php": {
        "a.php": r'''<?php
class Job {
  private $cmd;
  function __construct($cmd) { $this->cmd = $cmd; }
  function run() { system('x ' . $this->cmd); } // RUN a
}
class Safe {
  private $cmd;
  private $note;
  function __construct($cmd, $note) { $this->cmd = $cmd; $this->note = $note; }
  function run() { system('x ' . $this->cmd); } // NOT b
}
class Late {
  public $cmd;
  function run() { system('x ' . $this->cmd); } // RUN c
}
$j = new Job($_GET['q']);
$j->run();
$s = new Safe('ls', $_GET['q']);
$s->run();
$l = new Late();
$l->cmd = $_GET['q'];
$l->run();
''',
    },
    "o_kt": {
        "build.gradle.kts": r'''
''',
        "src/C.kt": r'''import org.springframework.web.bind.annotation.*

@RestController
class C(private val tool: Tool) {
    @GetMapping("/a") fun a(@RequestParam q: String) {
        val j = Job()
        j.cmd = q
        j.run()
    }
    @GetMapping("/b") fun b(@RequestParam q: String) { Safe("ls", q).run() }
    @GetMapping("/c") fun c(@RequestParam q: String) { Late(q).run() }
    @GetMapping("/d") fun d(@RequestParam q: String) { tool.run(q) }
}

class Job {
    var cmd: String = "ls"
    fun run() { Runtime.getRuntime().exec("x " + cmd) } // RUN a
}

class Safe(private val cmd: String, val note: String) {
    fun run() { Runtime.getRuntime().exec("x " + cmd) } // NOT b
}

class Late(q: String) {
    private val cmd = "x " + q
    private val n = q.length
    fun run() { Runtime.getRuntime().exec(cmd) } // RUN c
    fun size() { Runtime.getRuntime().exec("x " + n) } // NOT e
}

class Tool(private val base: String = "/opt") {
    fun run(q: String) { Runtime.getRuntime().exec(base + q) } // RUN d
}
''',
    },
}
