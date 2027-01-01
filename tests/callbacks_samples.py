"""콜백과 변수에 담은 함수를 지나는 값. 표시의 뜻은 marked.py"""
SRC = {
    # 콜백 안에서 읽는 this.x: 다른 메서드가 담아 둔 값
    "cb_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const { exec } = require("child_process");
const app = express();
const tags = require("./tags");

class Runner {
  keep(q) { this.cmd = q; this.safe = "ls"; }
  arrow() { [1, 2].forEach(() => { exec(this.cmd); }); } // RUN:CMDI js_arrow
  later() { setTimeout(() => exec(this.cmd), 10); } // RUN:CMDI js_later
  fixed() { [1, 2].forEach(() => { exec(this.safe); }); } // NOT:CMDI js_fixed
  own() { this.cmd = "ls"; [1].forEach(() => { exec(this.cmd); }); } // NOT:CMDI js_own
  alias() { const self = this; [1].forEach(function () { exec(self.cmd); }); } // RUN:CMDI js_alias
  bound() { [1].forEach(function () { exec(this.cmd); }.bind(this)); } // RUN:CMDI js_bound
  lent() { [1].forEach(function () { exec(this.cmd); }, this); } // RUN:CMDI js_lent
  other() { [{ cmd: "ls" }].forEach(function (x) { return x; }); tags.each(function () { exec(this.cmd); }); } // NOT:CMDI js_other_this
  deep() { [1].forEach(() => { [2].forEach(() => { exec(this.cmd); }); }); } // RUN:CMDI js_deep
  checked() { if (!["ls", "id"].includes(this.cmd)) return; [1].forEach(() => { exec(this.cmd); }); } // NOT:CMDI js_checked
}
const r = new Runner();
app.get("/run", (req, res) => {
  r.keep(req.query.cmd);
  r.arrow(); r.later(); r.fixed(); r.own(); r.alias(); r.bound(); r.lent(); r.other(); r.deep(); r.checked();
  res.end();
});
app.listen(3000);
""",
    },
    # 콜백 안에서 우리 함수를 거친 배열: 콜백의 인자는 바깥 함수의 이름이 아니지만 배열에 든 값은 그대로다
    "cb_shape": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const { exec } = require("child_process");
const { shape, tag } = require("./shape");
const app = express();
app.use(express.json());

app.post("/1", (req, res) => {
  const rows = req.body.rows.map((r) => shape(r));
  exec("ls " + rows[0].name); // RUN:CMDI js_shaped
  res.end();
});

app.post("/2", (req, res) => {
  const names = req.body.names.filter((n) => n).map((n) => tag(n)).filter((n) => n.length > 1);
  exec("ls " + names.join(" ")); // RUN:CMDI js_tagged
  res.end();
});

app.post("/3", (req, res) => {
  const names = ["a", "b"].map((n) => tag(n));
  exec("ls " + names.join(" ")); // NOT:CMDI js_tagged_fixed
  res.end();
});

app.post("/4", (req, res) => {
  const names = req.body.names.map(function (n) { return tag(n); });
  exec("ls " + names.join(" ")); // RUN:CMDI js_tagged_fn
  res.end();
});

function copyAll(rows) {
  for (const row of rows.map((r) => shape(r))) {
    const { name } = row;
    exec("cp " + name); // RUN:CMDI js_shaped_arg
  }
}
app.post("/5", (req, res) => { copyAll(req.body.rows); res.end(); });
app.listen(3000);
""",
        "shape.js": r"""exports.shape = (row) => ({ name: row.name, at: Date.now() });
exports.tag = (x) => "-" + x;
""",
    },
    "cb_php": {
        "index.php": r"""<?php
class Runner {
    private $cmd; private $safe;
    public function keep($q) { $this->cmd = $q; $this->safe = "ls"; }
    public function each() {
        array_map(function ($x) {
            system($this->cmd); // RUN:CMDI php_closure
        }, [1, 2]);
    }
    public function short() {
        array_map(fn($x) => system($this->cmd), [1]); // RUN:CMDI php_fn
    }
    public function fixed() {
        array_map(function ($x) {
            system($this->safe); // NOT:CMDI php_fixed
        }, [1, 2]);
    }
    public function own() {
        $this->cmd = "ls";
        array_map(function ($x) {
            system($this->cmd); // NOT:CMDI php_own
        }, [1, 2]);
    }
}
$r = new Runner();
$r->keep($_GET["cmd"]);
$r->each(); $r->short(); $r->fixed(); $r->own();
""",
    },
    "cb_ts": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.ts": r"""import express from "express";
import { exec } from "child_process";
const app = express();

class Runner {
  private cmd: string = "";
  private safe = "ls";
  keep(q: string) { this.cmd = q; }
  arrow() { [1, 2].map(() => { exec(this.cmd); }); } // RUN:CMDI ts_arrow
  async promise() { await new Promise((ok) => { exec(this.cmd, ok); }); } // RUN:CMDI ts_promise
  fixed() { [1, 2].map(() => { exec(this.safe); }); } // NOT:CMDI ts_fixed
}
const r = new Runner();
app.get("/run", async (req, res) => {
  r.keep(String(req.query.cmd));
  r.arrow(); await r.promise(); r.fixed();
  res.end();
});
app.listen(3000);
""",
    },
    "cb_cs": {
        "cb.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Controllers/RunController.cs": r"""using System.Diagnostics;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase
{
    [HttpGet]
    public IActionResult Get(string cmd)
    {
        var r = new Runner();
        r.Keep(cmd);
        r.Each(); r.Fixed(); r.Bare(); r.Shadow();
        return Ok();
    }
}

public class Runner
{
    private string cmd = "";
    private string safe = "ls";
    public void Keep(string q) { this.cmd = q; }
    public void Each()
    {
        new[] { 1, 2 }.ToList().ForEach(x => {
            Process.Start("/bin/sh", "-c " + this.cmd); // RUN:CMDI cs_lambda
        });
    }
    public void Fixed()
    {
        new[] { 1, 2 }.ToList().ForEach(x => {
            Process.Start("/bin/sh", "-c " + this.safe); // NOT:CMDI cs_fixed
        });
    }
    public void Bare()
    {
        new[] { 1, 2 }.ToList().ForEach(x => {
            Process.Start("/bin/sh", "-c " + cmd); // RUN:CMDI cs_bare
        });
    }
    public void Shadow()
    {
        var cmd = "ls";
        new[] { 1, 2 }.ToList().ForEach(x => {
            Process.Start("/bin/sh", "-c " + cmd); // NOT:CMDI cs_shadow
        });
    }
}
""",
    },
    "cb_java": {
        "pom.xml": '<project><artifactId>cb</artifactId></project>\n',
        "src/main/java/a/Finder.java": r"""package a;

import java.util.Map;
import java.util.function.Consumer;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Finder {
    private static void find(String name, Class<?> type, Map<String, String> all) {
        find(name, s -> run(s), type.getSimpleName(), all);
    }

    private static void find(String name, String kind, Map<String, String> all) {
        find(name, s -> run(s), kind, all);
    }

    private static void find(String name, Consumer<String> then, String kind, Map<String, String> all) {
        then.accept(all.get(kind));
        then.accept(kind);
    }

    private static void run(String s) {
        try {
            Runtime.getRuntime().exec(s); // RUN:CMDI java_overload
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @GetMapping("/a")
    public void a(@RequestParam String kind) {
        find("x", kind, Map.of());
    }
}
""",
        "src/main/java/a/RunController.java": r"""package a;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class RunController {
    @GetMapping("/run")
    public String run(@RequestParam String cmd) {
        Runner r = new Runner();
        r.keep(cmd);
        r.each();
        r.fixed();
        return "ok";
    }
}

class Runner {
    private String cmd;
    private String safe = "ls";

    void keep(String q) { this.cmd = q; }

    void each() {
        List.of(1, 2).forEach(x -> {
            try { Runtime.getRuntime().exec(this.cmd); } catch (Exception e) { } // RUN:CMDI java_lambda
        });
    }

    void fixed() {
        List.of(1, 2).forEach(x -> {
            try { Runtime.getRuntime().exec(this.safe); } catch (Exception e) { } // NOT:CMDI java_fixed
        });
    }
}
""",
    },
    "cb_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/RunController.kt": r"""package a

import org.springframework.web.bind.annotation.*

@RestController
class RunController {
    @GetMapping("/run")
    fun run(@RequestParam cmd: String): String {
        val r = Runner()
        r.keep(cmd)
        r.each()
        r.fixed()
        return "ok"
    }
}

class Runner {
    private var cmd = ""
    private var safe = "ls"

    fun keep(q: String) { this.cmd = q }

    fun each() {
        listOf(1, 2).forEach {
            Runtime.getRuntime().exec(this.cmd) // RUN:CMDI kt_lambda
        }
    }

    fun fixed() {
        listOf(1, 2).forEach {
            Runtime.getRuntime().exec(this.safe) // NOT:CMDI kt_fixed
        }
    }
}
""",
    },
    "cb_py": {
        "requirements.txt": 'flask\n',
        "app.py": r"""import os
from flask import Flask, request

app = Flask(__name__)


class Runner:
    def __init__(self):
        self.cmd = ""
        self.safe = "ls"

    def keep(self, q):
        self.cmd = q

    def each(self):
        def one(x):
            os.system(self.cmd)  # RUN:CMDI py_inner
        for i in (1, 2):
            one(i)

    def lam(self):
        list(map(lambda x: os.system(self.cmd), [1]))  # RUN:CMDI py_lambda

    def fixed(self):
        def one(x):
            os.system(self.safe)  # NOT:CMDI py_fixed
        one(1)


@app.route("/run")
def run():
    r = Runner()
    r.keep(request.args["cmd"])
    r.each()
    r.lam()
    r.fixed()
    return "ok"
""",
    },
    "cb_rb": {
        "Gemfile": "gem 'sinatra'\n",
        "app.rb": r"""require 'sinatra'

class Runner
  def keep(q)
    @cmd = q
    @safe = "ls"
  end

  def go
    [1, 2].each do |x|
      system(@cmd) # RUN:CMDI rb_block
    end
  end

  def fixed
    [1, 2].each do |x|
      system(@safe) # NOT:CMDI rb_fixed
    end
  end
end

get '/run' do
  r = Runner.new
  r.keep(params[:cmd])
  r.go
  r.fixed
  'ok'
end
""",
    },
    "cb_go": {
        "go.mod": r"""module cb

go 1.22
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"
)

type Runner struct {
	cmd  string
	safe string
}

func (r *Runner) Keep(q string) {
	r.cmd = q
	r.safe = "ls"
}

func (r *Runner) Each() {
	go func() {
		exec.Command("sh", "-c", r.cmd).Run() // RUN:CMDI go_closure
	}()
}

func (r *Runner) Fixed() {
	go func() {
		exec.Command("sh", "-c", r.safe).Run() // NOT:CMDI go_fixed
	}()
}

func (r *Runner) Named() {
	run := func(n int) {
		exec.Command("sh", "-c", r.cmd).Run() // RUN:CMDI go_named
	}
	run(1)
}

func handle(w http.ResponseWriter, req *http.Request) {
	r := &Runner{}
	r.Keep(req.URL.Query().Get("cmd"))
	r.Each()
	r.Fixed()
	r.Named()
}

func main() {
	http.HandleFunc("/run", handle)
	http.ListenAndServe(":80", nil)
}
""",
    },
    "cb_java2": {
        "pom.xml": '<project><artifactId>cb2</artifactId></project>\n',
        "src/main/java/a/RunController.java": r"""package a;

import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class RunController {
    @GetMapping("/run")
    public String run(@RequestParam String cmd) {
        Runner r = new Runner();
        r.keep(cmd);
        r.bare();
        r.thread();
        r.fixed();
        r.outer();
        return "ok";
    }
}

class Runner {
    private String cmd = "";
    private String safe = "ls";

    void keep(String q) { cmd = q; }

    void bare() {
        List.of(1, 2).forEach(x -> {
            try { Runtime.getRuntime().exec(cmd); } catch (Exception e) { } // RUN:CMDI java_bare
        });
    }

    void thread() {
        new Thread(new Runnable() {
            public void run() {
                try { Runtime.getRuntime().exec(cmd); } catch (Exception e) { } // RUN:CMDI java_anonymous
            }
        }).start();
    }

    void outer() {
        new Thread(new Runnable() {
            public void run() {
                try { Runtime.getRuntime().exec(Runner.this.cmd); } catch (Exception e) { } // RUN:CMDI java_outer_this
            }
        }).start();
    }

    void fixed() {
        new Thread(new Runnable() {
            public void run() {
                try { Runtime.getRuntime().exec(safe); } catch (Exception e) { } // NOT:CMDI java_fixed2
            }
        }).start();
    }
}
""",
    },
    "cb_kt2": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/RunController.kt": r"""package a

import org.springframework.web.bind.annotation.*

@RestController
class RunController {
    @GetMapping("/run")
    fun run(@RequestParam cmd: String): String {
        val r = Runner()
        r.keep(cmd)
        r.bare()
        r.fixed()
        r.nested()
        return "ok"
    }
}

class Runner {
    private var cmd = ""
    private var safe = "ls"

    fun keep(q: String) { cmd = q }

    fun bare() {
        listOf(1, 2).forEach {
            Runtime.getRuntime().exec(cmd) // RUN:CMDI kt_bare
        }
    }

    fun nested() {
        listOf(1, 2).forEach { a ->
            listOf(3).forEach { b ->
                Runtime.getRuntime().exec(cmd) // RUN:CMDI kt_nested
            }
        }
    }

    fun fixed() {
        listOf(1, 2).forEach {
            Runtime.getRuntime().exec(safe) // NOT:CMDI kt_fixed2
        }
    }
}
""",
    },
    "cb_php2": {
        "index.php": r"""<?php
class Runner {
    private $cmd; private $list = [];
    public function keep($q) { $this->cmd = $q; }
    public function nested() {
        array_map(function ($x) {
            array_map(function ($y) {
                system($this->cmd); // RUN:CMDI php_nested
            }, [3]);
        }, [1, 2]);
    }
    public function self() {
        $self = $this;
        array_map(function ($x) use ($self) {
            system($self->cmd); // RUN:CMDI php_self
        }, [1, 2]);
    }
    public function fromArg($c) {
        array_map(function ($x) use ($c) {
            system($c); // NOT:CMDI php_arg_fixed
        }, [1, 2]);
    }
}
$r = new Runner();
$r->keep($_GET["cmd"]);
$r->nested(); $r->self(); $r->fromArg("ls");
""",
    },
    "cb_new": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const { exec } = require("child_process");
const app = express();

class Job {
  constructor(cmd) { this.cmd = cmd; this.name = "x"; }
  run() { [1].forEach(() => exec(this.cmd)); } // RUN:CMDI new_arrow
  same() { [1].forEach(() => exec("echo " + this.name)); } // NOT:CMDI new_fixed
}
class Fixed {
  constructor(cmd) { this.cmd = cmd; }
  run() { [1].forEach(() => exec(this.cmd)); } // NOT:CMDI new_only_fixed
}
app.get("/run", (req, res) => {
  const j = new Job(req.query.cmd);
  j.run(); j.same();
  new Fixed("ls").run();
  res.end();
});
app.listen(3000);
""",
    },
    # Go 의 안쪽 함수
    "gc_go": {
        "go.mod": r"""module gc

go 1.22
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"
	"sync"

	"gorm.io/gorm"
)

var db *gorm.DB

func spawn(f func()) { f() }

func with(c string, f func(string)) { f(c) }

func goA(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	go func() {
		exec.Command("sh", "-c", cmd).Run() // RUN:CMDI go_go
	}()
}

func goB(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	go func(c string) {
		exec.Command("sh", "-c", c).Run() // RUN:CMDI go_go_arg
	}(cmd)
}

func goC(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	run := func() {
		exec.Command("sh", "-c", cmd).Run() // RUN:CMDI go_named
	}
	run()
}

func goD(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	run := func(c string) {
		exec.Command("sh", "-c", c).Run() // RUN:CMDI go_named_arg
	}
	run(cmd)
}

func goE(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	defer func() {
		exec.Command("sh", "-c", cmd).Run() // RUN:CMDI go_defer
	}()
}

func goF(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	var once sync.Once
	once.Do(func() {
		exec.Command("sh", "-c", cmd).Run() // RUN:CMDI go_lib_cb
	})
}

func goG(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	db.Transaction(func(tx *gorm.DB) error {
		var out []string
		return tx.Raw("select * from t where name = '" + name + "'").Scan(&out).Error // RUN:SQLI go_tx
	})
}

func goH(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	spawn(func() {
		exec.Command("sh", "-c", cmd).Run() // RUN:CMDI go_own_cb
	})
}

func goI(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	with(cmd, func(c string) {
		exec.Command("sh", "-c", c).Run() // RUN:CMDI go_own_cb_arg
	})
}

func goJ(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	_ = cmd
	run := func(c string) {
		exec.Command("sh", "-c", c).Run() // NOT:CMDI go_named_fixed
	}
	run("ls")
}

func goK(w http.ResponseWriter, r *http.Request) {
	go func(c string) {
		exec.Command("sh", "-c", c).Run() // NOT:CMDI go_go_fixed
	}("ls")
}

func main() {
	http.HandleFunc("/a", goA)
	http.HandleFunc("/b", goB)
	http.HandleFunc("/c", goC)
	http.HandleFunc("/d", goD)
	http.HandleFunc("/e", goE)
	http.HandleFunc("/f", goF)
	http.HandleFunc("/g", goG)
	http.HandleFunc("/h", goH)
	http.HandleFunc("/i", goI)
	http.HandleFunc("/j", goJ)
	http.HandleFunc("/k", goK)
	http.ListenAndServe(":80", nil)
}
""",
    },
    # 변수에 담은 함수를 부른다
    "lf_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const { exec } = require("child_process");
const app = express();
app.get("/a", (req, res) => {
  const run = (c) => { exec(c); }; // RUN:CMDI js_local
  run(req.query.cmd);
  const two = function (c) { exec(c); }; // NOT:CMDI js_local_fixed
  two("ls");
  let three;
  three = (c) => exec(c); // RUN:CMDI js_later
  three(req.query.cmd);
  res.end();
});
app.listen(3000);
""",
    },
    "lf_py": {
        "requirements.txt": 'flask\n',
        "app.py": r"""import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/a")
def a():
    run = lambda c: os.system(c)  # RUN:CMDI py_lambda
    run(request.args["cmd"])
    two = lambda c: os.system(c)  # NOT:CMDI py_lambda_fixed
    two("ls")
    return "ok"
""",
    },
    "lf_php": {
        "index.php": r"""<?php
$run = function ($c) {
    system($c); // RUN:CMDI php_local
};
$run($_GET["cmd"]);
$two = fn($c) => system($c); // NOT:CMDI php_local_fixed
$two("ls");
$three = fn($c) => system($c); // RUN:CMDI php_arrow
$three($_GET["cmd"]);
""",
    },
    "lf_go": {
        "go.mod": r"""module lf

go 1.22
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"
)

func a(w http.ResponseWriter, r *http.Request) {
	run := func(c string) {
		exec.Command("sh", "-c", c).Run() // RUN:CMDI go_local
	}
	run(r.URL.Query().Get("cmd"))
	two := func(c string) {
		exec.Command("sh", "-c", c).Run() // NOT:CMDI go_local_fixed
	}
	two("ls")
	var three func(c string)
	three = func(c string) {
		exec.Command("sh", "-c", c).Run() // RUN:CMDI go_later
	}
	three(r.URL.Query().Get("cmd"))
	go run("ls")
}

func main() {
	http.HandleFunc("/a", a)
	http.ListenAndServe(":80", nil)
}
""",
    },
    "lf_cs": {
        "lf.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Controllers/RunController.cs": r"""using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase
{
    [HttpGet]
    public IActionResult Get(string cmd)
    {
        Action<string> run = c => {
            Process.Start("/bin/sh", "-c " + c); // RUN:CMDI cs_action
        };
        run(cmd);
        Action<string> two = c => {
            Process.Start("/bin/sh", "-c " + c); // NOT:CMDI cs_action_fixed
        };
        two("ls");
        void Local(string c)
        {
            Process.Start("/bin/sh", "-c " + c); // RUN:CMDI cs_local
        }
        Local(cmd);
        Func<string, int> three = c => {
            Process.Start("/bin/sh", "-c " + c); // RUN:CMDI cs_invoke
            return 1;
        };
        three.Invoke(cmd);
        return Ok();
    }
}
""",
    },
    "lf_java": {
        "pom.xml": '<project><artifactId>lf</artifactId></project>\n',
        "src/main/java/a/RunController.java": r"""package a;

import java.util.function.Consumer;
import java.util.function.Function;
import org.springframework.web.bind.annotation.*;

@RestController
public class RunController {
    @GetMapping("/run")
    public String run(@RequestParam String cmd) {
        Consumer<String> go = c -> {
            try { Runtime.getRuntime().exec(c); } catch (Exception e) { } // RUN:CMDI java_consumer
        };
        go.accept(cmd);
        return "ok";
    }
    @GetMapping("/run2")
    public String run2(@RequestParam String cmd) {
        Consumer<String> two = d -> {
            try { Runtime.getRuntime().exec(d); } catch (Exception e) { } // NOT:CMDI java_consumer_fixed
        };
        two.accept("ls");
        return "ok";
    }
    @GetMapping("/run3")
    public String run3(@RequestParam String cmd) {
        Function<String, String> f = e -> "echo " + e;
        try { Runtime.getRuntime().exec(f.apply(cmd)); } catch (Exception x) { } // RUN:CMDI java_function
        return "ok";
    }
}
""",
    },
    "lf_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/RunController.kt": r"""package a

import org.springframework.web.bind.annotation.*

@RestController
class RunController {
    @GetMapping("/run")
    fun run(@RequestParam cmd: String): String {
        val go = { c: String ->
            Runtime.getRuntime().exec(c) // RUN:CMDI kt_lambda
        }
        go(cmd)
        return "ok"
    }

    @GetMapping("/run2")
    fun run2(@RequestParam cmd: String): String {
        val two = { d: String ->
            Runtime.getRuntime().exec(d) // NOT:CMDI kt_lambda_fixed
        }
        two("ls")
        return "ok"
    }

    @GetMapping("/run3")
    fun run3(@RequestParam cmd: String): String {
        fun inner(e: String) {
            Runtime.getRuntime().exec(e) // RUN:CMDI kt_local_fun
        }
        inner(cmd)
        return "ok"
    }
}
""",
    },
    "lf_rb": {
        "Gemfile": "gem 'sinatra'\n",
        "app.rb": r"""require 'sinatra'

get '/a' do
  run = ->(c) { system(c) } # RUN:CMDI rb_lambda
  run.call(params[:cmd])
  two = ->(d) { system(d) } # NOT:CMDI rb_lambda_fixed
  two.call('ls')
  three = lambda { |e| system(e) } # RUN:CMDI rb_lambda_word
  three.(params[:cmd])
  four = proc { |f| system(f) } # RUN:CMDI rb_proc
  four[params[:cmd]]
  'ok'
end
""",
    },
    # 같은 함수를 두 번 부른다: 하나는 출처를 모르는 값, 하나는 요청 값
    "tw_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const { exec } = require("child_process");
const app = express();
function run(c) { exec(c); } // RUN:CMDI js_twice
app.get("/a", (req, res) => {
  run(app.locals.note);
  run(req.query.cmd);
  res.end();
});
function run2(c) { exec(c); } // RUN:CMDI js_twice_reverse
app.get("/b", (req, res) => {
  run2(req.query.cmd);
  run2(app.locals.note);
  res.end();
});
class Box {
  constructor() { this.note = something; }
  one(req) { this.go(this.note); this.go(req.query.cmd); }
  go(c) { exec(c); } // RUN:CMDI js_field_first
}
const b = new Box();
app.get("/c", (req, res) => { b.one(req); res.end(); });
app.listen(3000);
""",
    },
    "tw_py": {
        "requirements.txt": 'flask\n',
        "app.py": r"""import os
from flask import Flask, request
import settings_mod

app = Flask(__name__)


def run(c):
    os.system(c)  # RUN:CMDI py_twice


@app.route("/a")
def a():
    run(g_state.name)
    run(request.args["cmd"])
    return "ok"
""",
    },
    "tw_java": {
        "pom.xml": '<project><artifactId>tw</artifactId></project>\n',
        "src/main/java/a/RunController.java": r"""package a;

import org.springframework.web.bind.annotation.*;

@RestController
public class RunController {
    private Settings settings;

    @GetMapping("/run")
    public String run(@RequestParam String cmd) throws Exception {
        go(settings.name());
        go(cmd);
        return "ok";
    }

    private void go(String c) throws Exception {
        Runtime.getRuntime().exec(c); // RUN:CMDI java_twice
    }
}
""",
    },
    "tw_php": {
        "index.php": r"""<?php
function run($c) {
    system($c); // RUN:CMDI php_twice
}
run($config->name);
run($_GET["cmd"]);
""",
    },
    "tw_go": {
        "go.mod": r"""module tw

go 1.22
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"
)

func run(c string) {
	exec.Command("sh", "-c", c).Run() // RUN:CMDI go_twice
}

func a(w http.ResponseWriter, r *http.Request) {
	run(state.name)
	run(r.URL.Query().Get("cmd"))
}

func main() {
	http.HandleFunc("/a", a)
	http.ListenAndServe(":80", nil)
}
""",
    },
    # 직접 만든 함수에 넘긴 콜백이 받는 값
    "oc_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const http = require("http");
const { exec } = require("child_process");
const app = express();
function readBody(req, cb) {
  let b = "";
  req.on("data", (c) => { b += c; });
  req.on("end", () => cb(b));
}
http.createServer((req, res) => {
  readBody(req, (body) => { exec(body); res.end(); }); // RUN:CMDI js_read_body
}).listen(80);
function withCmd(c, f) { return f(c); }
app.get("/a", (req, res) => {
  withCmd(req.query.cmd, (x) => { exec(x); }); // RUN:CMDI js_with
  res.end();
});
app.get("/b", (req, res) => {
  withCmd("ls", (y) => { exec(y); }); // NOT:CMDI js_with_fixed
  res.end();
});
function go(z) { exec(z); } // RUN:CMDI js_with_name
app.get("/c", (req, res) => {
  withCmd(req.query.cmd, go);
  res.end();
});
function safe(z) { exec(z); } // NOT:CMDI js_with_name_fixed
app.get("/d", (req, res) => {
  withCmd("ls", safe);
  res.end();
});
app.get("/e", (req, res) => {
  withCmd(req.query.cmd, function (x) { exec("ls " + x.length); }); // NOT:CMDI js_with_len
  res.end();
});
const once = (cb) => cb(null, "ls");
app.get("/f", (req, res) => {
  once((err, v) => { exec(v); }); // NOT:CMDI js_inner_fixed
  res.end();
});
app.listen(3000);
""",
    },
    "oc_py": {
        "requirements.txt": 'flask\n',
        "app.py": r"""import os
from flask import Flask, request

app = Flask(__name__)


def with_cmd(c, f):
    return f(c)


def go(x):
    os.system(x)  # RUN:CMDI py_with_name


def safe(x):
    os.system(x)  # NOT:CMDI py_with_name_fixed


@app.route("/a")
def a():
    with_cmd(request.args["cmd"], go)
    return "ok"


@app.route("/b")
def b():
    with_cmd("ls", safe)
    return "ok"


@app.route("/c")
def c():
    with_cmd(request.args["cmd"], lambda y: os.system(y))  # RUN:CMDI py_with_lambda
    return "ok"


@app.route("/d")
def d():
    with_cmd("ls", lambda z: os.system(z))  # NOT:CMDI py_with_lambda_fixed
    return "ok"
""",
    },
    "oc_php": {
        "index.php": r"""<?php
function with_cmd($c, $f) { return $f($c); }
with_cmd($_GET["cmd"], function ($x) {
    system($x); // RUN:CMDI php_with
});
with_cmd("ls", function ($y) {
    system($y); // NOT:CMDI php_with_fixed
});
function with_call($c, callable $f) { return call_user_func($f, $c); }
with_call($_GET["cmd"], function ($z) {
    system($z); // RUN:CMDI php_with_cuf
});
""",
    },
    "oc_go": {
        "go.mod": r"""module oc

go 1.22
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"
)

func with(c string, f func(string)) { f(c) }

func a(w http.ResponseWriter, r *http.Request) {
	with(r.URL.Query().Get("cmd"), func(x string) {
		exec.Command("sh", "-c", x).Run() // RUN:CMDI go_with
	})
	with("ls", func(y string) {
		exec.Command("sh", "-c", y).Run() // NOT:CMDI go_with_fixed
	})
}

func main() {
	http.HandleFunc("/a", a)
	http.ListenAndServe(":80", nil)
}
""",
    },
    "oc_cs": {
        "oc.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Controllers/RunController.cs": r"""using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase
{
    private void With(string c, Action<string> f) { f(c); }

    [HttpGet("a")]
    public IActionResult A(string cmd)
    {
        With(cmd, x => {
            Process.Start("/bin/sh", "-c " + x); // RUN:CMDI cs_with
        });
        return Ok();
    }

    [HttpGet("b")]
    public IActionResult B(string cmd)
    {
        With("ls", y => {
            Process.Start("/bin/sh", "-c " + y); // NOT:CMDI cs_with_fixed
        });
        return Ok();
    }
}
""",
    },
    "oc_java": {
        "pom.xml": '<project><artifactId>oc</artifactId></project>\n',
        "src/main/java/a/RunController.java": r"""package a;

import java.util.function.Consumer;
import org.springframework.web.bind.annotation.*;

@RestController
public class RunController {
    private void with(String c, Consumer<String> f) { f.accept(c); }

    @GetMapping("/a")
    public String a(@RequestParam String cmd) {
        with(cmd, x -> {
            try { Runtime.getRuntime().exec(x); } catch (Exception e) { } // RUN:CMDI java_with
        });
        return "ok";
    }

    @GetMapping("/b")
    public String b(@RequestParam String cmd) {
        with("ls", y -> {
            try { Runtime.getRuntime().exec(y); } catch (Exception e) { } // NOT:CMDI java_with_fixed
        });
        return "ok";
    }

    private void go(String z) {
        try { Runtime.getRuntime().exec(z); } catch (Exception e) { } // RUN:CMDI java_with_ref
    }

    @GetMapping("/c")
    public String c(@RequestParam String cmd) {
        with(cmd, this::go);
        return "ok";
    }
}
""",
    },
    "oc_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/RunController.kt": r"""package a

import org.springframework.web.bind.annotation.*

@RestController
class RunController {
    private fun runWith(c: String, f: (String) -> Unit) { f(c) }

    @GetMapping("/a")
    fun a(@RequestParam cmd: String): String {
        runWith(cmd) { x ->
            Runtime.getRuntime().exec(x) // RUN:CMDI kt_with
        }
        return "ok"
    }

    @GetMapping("/b")
    fun b(@RequestParam cmd: String): String {
        runWith("ls") { y ->
            Runtime.getRuntime().exec(y) // NOT:CMDI kt_with_fixed
        }
        return "ok"
    }
}
""",
    },
    "oc_rb": {
        "Gemfile": "gem 'sinatra'\n",
        "app.rb": r"""require 'sinatra'

def with(c)
  yield c
end

def with_block(c, &block)
  block.call(c)
end

get '/a' do
  with(params[:cmd]) do |x|
    system(x) # RUN:CMDI rb_yield
  end
  'ok'
end

get '/b' do
  with('ls') do |y|
    system(y) # NOT:CMDI rb_yield_fixed
  end
  'ok'
end

get '/c' do
  with_block(params[:cmd]) do |z|
    system(z) # RUN:CMDI rb_block_call
  end
  'ok'
end
""",
    },
    # 콜백을 여러 곳에서 넘긴다: 서로의 값이 섞이면 안 된다
    "mx_js": {
        "package.json": '{"dependencies": {"express": "4"}}\n',
        "app.js": r"""const express = require("express");
const { exec } = require("child_process");
const app = express();
const OK = ["ls", "id"];
function each(c, f) { f(c); }
function checked(c, f) { if (!OK.includes(c)) return; f(c); }
function pass(c, g) { each(c, g); }
function parse(req, done) {
  let raw = "";
  req.on("data", (p) => (raw += p));
  req.on("end", () => { done(null, JSON.parse(raw)); });
}
function err(req, done) { done(new Error("x"), null); }
app.get("/a", (req, res) => { each(req.query.a, (x) => { res.set("x", "1"); }); each("ls", (y) => { exec(y); }); res.end(); }); // NOT:CMDI js_other_call
app.get("/b", (req, res) => { checked(req.query.b, (x) => { exec(x); }); res.end(); }); // NOT:CMDI js_checked_inside
app.get("/c", (req, res) => { pass(req.query.c, (x) => { exec(x); }); res.end(); }); // RUN:CMDI js_pass_on
app.get("/d", (req, res) => { pass("ls", (x) => { exec(x); }); res.end(); }); // NOT:CMDI js_pass_on_fixed
app.post("/e", (req, res) => {
  parse(req, (e, body) => { exec(body.cmd); res.end(); }); // RUN:CMDI js_parse
});
app.post("/f", (req, res) => {
  parse(req, (e, body) => { exec("ls " + (e ? "a" : "b")); res.end(); }); // NOT:CMDI js_parse_error_only
});
app.get("/g", (req, res) => { err(req, (e, v) => { exec("echo " + e.message); }); res.end(); }); // NOT:CMDI js_err
function twice(c, f) { f("ls"); f(c); }
app.get("/h", (req, res) => { twice(req.query.h, (x) => { exec(x); }); res.end(); }); // RUN:CMDI js_twice_inside
function obj(c, f) { f({ cmd: c, tag: "ls" }); }
app.get("/i", (req, res) => { obj(req.query.i, (o) => { exec(o.cmd); }); res.end(); }); // RUN:CMDI js_slot
app.get("/j", (req, res) => { obj(req.query.i, (o) => { exec(o.tag); }); res.end(); }); // NOT:CMDI js_slot_fixed
async function tx(work) { const c = { run: (s) => s }; return work(c); }
app.get("/k", async (req, res) => { await tx(async (t) => { exec("ls " + t.id); }); res.end(); }); // NOT:CMDI js_tx
app.get("/l", async (req, res) => { const q = req.query.q; await tx(async (t) => { exec(q); }); res.end(); }); // RUN:CMDI js_tx_outer
class Q {
  each(c, f) { f(c); }
  go(req) { this.each(req.query.m, (x) => { exec(x); }); } // RUN:CMDI js_method
  stay() { this.each("ls", (x) => { exec(x); }); } // NOT:CMDI js_method_fixed
}
const q = new Q();
app.get("/m", (req, res) => { q.go(req); q.stay(); res.end(); });
app.listen(3000);
""",
    },
    "mx_py": {
        "requirements.txt": 'flask\n',
        "app.py": r"""import os
from flask import Flask, request

app = Flask(__name__)
OK = ("ls", "id")


def each(c, f):
    f(c)


def checked(c, f):
    if c not in OK:
        return
    f(c)


def outer(c, g):
    each(c, g)


@app.route("/a")
def a():
    each(request.args["a"], lambda x: print(x))
    each("ls", lambda y: os.system(y))  # NOT:CMDI py_other_call
    return "ok"


@app.route("/b")
def b():
    checked(request.args["b"], lambda x: os.system(x))  # NOT:CMDI py_checked_inside
    return "ok"


@app.route("/c")
def c():
    outer(request.args["c"], lambda x: os.system(x))  # RUN:CMDI py_pass_on
    return "ok"


@app.route("/d")
def d():
    outer("ls", lambda x: os.system(x))  # NOT:CMDI py_pass_on_fixed
    return "ok"


def one(z):
    os.system(z)  # RUN:CMDI py_named_keyword


@app.route("/e")
def e():
    each(f=one, c=request.args["e"])
    return "ok"


class Job:
    def run(self, z):
        os.system(z)  # RUN:CMDI py_bound_method

    def go(self, q):
        each(q, self.run)


@app.route("/f")
def f():
    Job().go(request.args["f"])
    return "ok"
""",
    },
    "mx_go": {
        "go.mod": r"""module mx

go 1.22
""",
        "main.go": r"""package main

import (
	"net/http"
	"os/exec"
)

func each(c string, f func(string)) { f(c) }

func outer(c string, g func(string)) { each(c, g) }

type Job struct{ note string }

func (j *Job) run(c string) {
	exec.Command("sh", "-c", c).Run() // RUN:CMDI go_method_value
}

func (j *Job) stay(c string) {
	exec.Command("sh", "-c", c).Run() // NOT:CMDI go_method_value_fixed
}

func a(w http.ResponseWriter, r *http.Request) {
	j := &Job{}
	each(r.URL.Query().Get("a"), j.run)
	each("ls", j.stay)
	outer(r.URL.Query().Get("a"), func(x string) {
		exec.Command("sh", "-c", x).Run() // RUN:CMDI go_pass_on
	})
	outer("ls", func(x string) {
		exec.Command("sh", "-c", x).Run() // NOT:CMDI go_pass_on_fixed
	})
}

func main() {
	http.HandleFunc("/a", a)
	http.ListenAndServe(":80", nil)
}
""",
    },
    "mx_php": {
        "index.php": r"""<?php
class Job {
    public function each($c, callable $f) { $f($c); }
    public function run($c) {
        system($c); // RUN:CMDI php_method_name
    }
    public function stay($c) {
        system($c); // NOT:CMDI php_method_name_fixed
    }
    public function go() {
        $this->each($_GET["a"], [$this, 'run']);
        $this->each("ls", [$this, 'stay']);
        $this->each($_GET["b"], function ($x) {
            system($x); // RUN:CMDI php_method_closure
        });
    }
}
function by_name($c) {
    system($c); // RUN:CMDI php_string_name
}
function each_of($c, $f) { return $f($c); }
each_of($_GET["c"], 'by_name');
(new Job())->go();
""",
    },
    "mx_java": {
        "pom.xml": '<project><artifactId>mx</artifactId></project>\n',
        "src/main/java/a/RunController.java": r"""package a;

import org.springframework.web.bind.annotation.*;

interface Step { void go(String s, int n); }

@RestController
public class RunController {
    private void each(String c, Step f) { f.go(c, 1); }
    private void outer(String c, Step g) { each(c, g); }

    @GetMapping("/a")
    public String a(@RequestParam String cmd) {
        each(cmd, (x, n) -> {
            try { Runtime.getRuntime().exec(x); } catch (Exception e) { } // RUN:CMDI java_own_interface
        });
        each(cmd, (y, n) -> {
            try { Runtime.getRuntime().exec("ls " + n); } catch (Exception e) { } // NOT:CMDI java_second_name
        });
        return "ok";
    }

    @GetMapping("/b")
    public String b(@RequestParam String cmd) {
        outer(cmd, (z, n) -> {
            try { Runtime.getRuntime().exec(z); } catch (Exception e) { } // RUN:CMDI java_pass_on
        });
        return "ok";
    }

    @GetMapping("/c")
    public String c(@RequestParam String cmd) {
        outer("ls", (w, n) -> {
            try { Runtime.getRuntime().exec(w); } catch (Exception e) { } // NOT:CMDI java_pass_on_fixed
        });
        return "ok";
    }
}
""",
    },
    "mx_kt": {
        "build.gradle.kts": 'plugins { kotlin("jvm") }\n',
        "src/main/kotlin/a/RunController.kt": r"""package a

import org.springframework.web.bind.annotation.*

@RestController
class RunController {
    private fun runWith(c: String, f: (String) -> Unit) { f(c) }
    private fun keep(c: String, f: () -> Unit) {
        Runtime.getRuntime().exec(c) // RUN:CMDI kt_first_arg
        f()
    }
    private fun calm(c: String, f: () -> Unit) {
        Runtime.getRuntime().exec(c) // NOT:CMDI kt_first_arg_fixed
        f()
    }

    @GetMapping("/a")
    fun a(@RequestParam cmd: String): String {
        runWith(cmd) {
            Runtime.getRuntime().exec(it) // RUN:CMDI kt_it
        }
        keep(cmd) { println("x") }
        calm("ls") { println(cmd) }
        return "ok"
    }

    @GetMapping("/b")
    fun b(@RequestParam cmd: String): String {
        runWith("ls") {
            Runtime.getRuntime().exec(it) // NOT:CMDI kt_it_fixed
        }
        return "ok"
    }
}
""",
    },
    "mx_cs": {
        "mx.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>\n',
        "Controllers/RunController.cs": r"""using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase
{
    private void Each(string c, Action<string> f) { f.Invoke(c); }
    private void Outer(string c, Action<string> g) => Each(c, g);
    private void Go(string z)
    {
        Process.Start("/bin/sh", "-c " + z); // RUN:CMDI cs_method_group
    }
    private void Stay(string z)
    {
        Process.Start("/bin/sh", "-c " + z); // NOT:CMDI cs_method_group_fixed
    }

    [HttpGet("a")]
    public IActionResult A(string cmd)
    {
        Each(cmd, Go);
        Each("ls", Stay);
        Outer(cmd, x => {
            Process.Start("/bin/sh", "-c " + x); // RUN:CMDI cs_pass_on
        });
        return Ok();
    }
}
""",
    },
    "mx_rb": {
        "Gemfile": "gem 'sinatra'\n",
        "app.rb": r"""require 'sinatra'

def each_of(c, f)
  f.call(c)
end

def go(z)
  system(z) # RUN:CMDI rb_method_object
end

def twice(c)
  yield 'ls'
  yield c
end

get '/a' do
  each_of(params[:a], method(:go))
  each_of(params[:b], ->(x) { system(x) }) # RUN:CMDI rb_lambda_arg
  each_of('ls', ->(y) { system(y) }) # NOT:CMDI rb_lambda_arg_fixed
  twice(params[:c]) { |w| system(w) } # RUN:CMDI rb_yield_twice
  'ok'
end
""",
    },
}
