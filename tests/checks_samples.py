"""값을 확인한 뒤에 쓰는 자리의 표본. RUN:유형 은 아무 글이나 닿는 줄, NOT:유형 은 확인한 값만 닿는 줄.

check · more: 확인하는 모양(조건문 · 갈래 · 도우미 · 던지는 확인 · 순서가 뒤바뀐 확인 · 일부만 보는 정규식)
body: 이름은 확인인데 본문이 필요한 것을 보지 않는 함수 · back: 도우미가 돌려주는 값
part: 일부 글자만 막는 확인(빗금만 · 따옴표만 · ..) · 다른 꼴로 적었다 푸는 값 · 풀기 전에 한 확인
"""

SRC = {
    'check_js': {
        'package.json': """{"name": "check_js", "dependencies": {"express": "4"}}""",
        'app.js': """const express = require('express');
const { exec } = require('child_process');
const app = express();
const ALLOWED = ['ls', 'pwd'];
const NAMES = new Set(['ls', 'pwd']);
const RX = /^[a-z]+$/;
function fine(x) { return ALLOWED.includes(x); }
function word(x) { return /^[a-z]+$/.test(x); }
function must(x) { if (!ALLOWED.includes(x)) throw new Error('no'); }
app.get('/1', (req, res) => { const q = req.query.q; if (!ALLOWED.includes(q)) return res.sendStatus(400); exec(q); }); // NOT:CMDI inlist
app.get('/2', (req, res) => { const q = req.query.q; if (NAMES.has(q)) { exec(q); } res.end(); }); // NOT:CMDI enter
app.get('/3', (req, res) => { const q = req.query.q; if (!RX.test(q)) return res.sendStatus(400); exec(q); }); // NOT:CMDI rx
app.get('/4', (req, res) => { const q = req.query.q; if (/^[a-z]+$/.test(q)) { exec(q); } res.end(); }); // NOT:CMDI rxenter
app.get('/5', (req, res) => { const q = req.query.q; if (q === 'ls' || q === 'pwd') { exec(q); } res.end(); }); // NOT:CMDI eqor
app.get('/6', (req, res) => { const q = req.query.q; if (q !== 'ls' && q !== 'pwd') return res.sendStatus(400); exec(q); }); // NOT:CMDI neand
app.get('/7', (req, res) => { const q = req.query.q;
  switch (q) {
    case 'ls':
    case 'pwd':
      exec(q); // NOT:CMDI case
      break;
    default:
      res.sendStatus(400);
  }
});
app.get('/8', (req, res) => { const q = ALLOWED.includes(req.query.q) ? req.query.q : 'ls'; exec(q); res.end(); }); // NOT:CMDI pick
app.get('/9', (req, res) => { const q = req.query.q; if (!fine(q)) return res.sendStatus(400); exec(q); }); // NOT:CMDI helper
app.get('/10', (req, res) => { const q = req.query.q; if (!word(q)) return res.sendStatus(400); exec(q); }); // NOT:CMDI helperrx
app.get('/11', (req, res) => { const q = req.query.q; must(q); exec(q); res.end(); }); // NOT:CMDI must
app.get('/12', (req, res) => { const q = req.query.q; const ok = ALLOWED.includes(q); if (!ok) return res.sendStatus(400); exec(q); }); // NOT:CMDI flag
app.get('/13', (req, res) => { const q = req.query.q; if (!q || !ALLOWED.includes(q)) { res.sendStatus(400); return; } exec(q); }); // NOT:CMDI orreject
app.get('/14', (req, res) => { const q = req.query.q; if (ALLOWED.indexOf(q) === -1) return res.sendStatus(400); exec(q); }); // NOT:CMDI indexof
app.get('/15', (req, res) => { const q = req.query.q; const hit = ALLOWED.find((a) => a === q); if (!hit) return res.sendStatus(400); exec(hit); }); // NOT:CMDI find
app.get('/16', (req, res) => { const q = req.query.q; if (q && ALLOWED.includes(q)) { exec(q); } res.end(); }); // NOT:CMDI andenter
app.get('/31', (req, res) => { const q = req.query.q; if (!ALLOWED.includes(req.query.p)) return res.sendStatus(400); exec(q); }); // RUN:CMDI other
app.get('/32', (req, res) => { const q = req.query.q; exec(q); if (!ALLOWED.includes(q)) return res.sendStatus(400); res.end(); }); // RUN:CMDI late
app.get('/33', (req, res) => { const q = req.query.q; if (!ALLOWED.includes(q)) console.log('odd'); exec(q); }); // RUN:CMDI log
app.get('/34', (req, res) => { const q = req.query.q; if (!/[a-z]+/.test(q)) return res.sendStatus(400); exec(q); }); // RUN:CMDI part
app.get('/35', (req, res) => { const q = req.query.q; if (ALLOWED.includes(q)) { res.end(); } else { exec(q); } }); // RUN:CMDI else
app.get('/36', (req, res) => { const q = req.query.q; if (ALLOWED.includes(q)) return res.end(); exec(q); }); // RUN:CMDI reverse
app.get('/37', (req, res) => { const q = req.query.q; if (q === 'ls' || q.length < 9) { exec(q); } res.end(); }); // RUN:CMDI orlen
app.get('/38', (req, res) => { const q = req.query.q; if (!ALLOWED.includes(q) && q !== '') return res.sendStatus(400); exec(req.query.p + q); }); // RUN:CMDI mixed
app.listen(3000);
""",
    },
    'check_py': {
        'requirements.txt': """flask==3.0
""",
        'app.py': """import os
import re
from flask import Flask, abort, request
app = Flask(__name__)
ALLOWED = ("ls", "pwd")
NAMES = {"ls", "pwd"}
RX = re.compile(r"^[a-z]+$")


def fine(x):
    return x in ALLOWED


def word(x):
    return bool(re.fullmatch(r"[a-z]+", x))


def must(x):
    if x not in ALLOWED:
        raise ValueError("no")


@app.route("/1")
def f1():
    q = request.args["q"]
    if q not in ALLOWED:
        abort(400)
    os.system(q)  # NOT:CMDI inlist


@app.route("/2")
def f2():
    q = request.args["q"]
    if q in NAMES:
        os.system(q)  # NOT:CMDI enter


@app.route("/3")
def f3():
    q = request.args["q"]
    if not RX.fullmatch(q):
        abort(400)
    os.system(q)  # NOT:CMDI rx


@app.route("/4")
def f4():
    q = request.args["q"]
    if re.fullmatch(r"[a-z]+", q):
        os.system(q)  # NOT:CMDI rxenter


@app.route("/5")
def f5():
    q = request.args["q"]
    if q == "ls" or q == "pwd":
        os.system(q)  # NOT:CMDI eqor


@app.route("/6")
def f6():
    q = request.args["q"]
    if q != "ls" and q != "pwd":
        abort(400)
    os.system(q)  # NOT:CMDI neand


@app.route("/7")
def f7():
    q = request.args["q"]
    match q:
        case "ls" | "pwd":
            os.system(q)  # NOT:CMDI case
        case _:
            abort(400)


@app.route("/8")
def f8():
    q = request.args["q"] if request.args["q"] in ALLOWED else "ls"
    os.system(q)  # NOT:CMDI pick


@app.route("/9")
def f9():
    q = request.args["q"]
    if not fine(q):
        abort(400)
    os.system(q)  # NOT:CMDI helper


@app.route("/10")
def f10():
    q = request.args["q"]
    if not word(q):
        abort(400)
    os.system(q)  # NOT:CMDI helperrx


@app.route("/11")
def f11():
    q = request.args["q"]
    must(q)
    os.system(q)  # NOT:CMDI must


@app.route("/12")
def f12():
    q = request.args["q"]
    ok = q in ALLOWED
    if not ok:
        abort(400)
    os.system(q)  # NOT:CMDI flag


@app.route("/13")
def f13():
    q = request.args["q"]
    if not q or q not in ALLOWED:
        abort(400)
    os.system(q)  # NOT:CMDI orreject


@app.route("/14")
def f14():
    q = request.args["q"]
    assert q in ALLOWED
    os.system(q)  # NOT:CMDI assert


@app.route("/15")
def f15():
    q = request.args["q"]
    for a in ALLOWED:
        if a == q:
            os.system(q)  # NOT:CMDI loop


@app.route("/16")
def f16():
    q = request.args["q"]
    if q and q in ALLOWED:
        os.system(q)  # NOT:CMDI andenter


@app.route("/31")
def f31():
    q = request.args["q"]
    if request.args["p"] not in ALLOWED:
        abort(400)
    os.system(q)  # RUN:CMDI other


@app.route("/32")
def f32():
    q = request.args["q"]
    os.system(q)  # RUN:CMDI late
    if q not in ALLOWED:
        abort(400)


@app.route("/33")
def f33():
    q = request.args["q"]
    if q not in ALLOWED:
        print("odd")
    os.system(q)  # RUN:CMDI log


@app.route("/34")
def f34():
    q = request.args["q"]
    if not re.search(r"[a-z]+", q):
        abort(400)
    os.system(q)  # RUN:CMDI part


@app.route("/35")
def f35():
    q = request.args["q"]
    if q in ALLOWED:
        return "ok"
    else:
        os.system(q)  # RUN:CMDI else


@app.route("/36")
def f36():
    q = request.args["q"]
    if q in ALLOWED:
        return "ok"
    os.system(q)  # RUN:CMDI reverse


@app.route("/37")
def f37():
    q = request.args["q"]
    if q == "ls" or len(q) < 9:
        os.system(q)  # RUN:CMDI orlen
""",
    },
    'check_java': {
        'pom.xml': """<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>h</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/shop/Run.java': """package shop;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import com.google.common.base.Preconditions;
import org.springframework.util.Assert;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
@RestController
public class Run {
    private static final List<String> ALLOWED = List.of("ls", "pwd");
    private static final Set<String> NAMES = Set.of("ls", "pwd");
    private static final Pattern RX = Pattern.compile("^[a-z]+$");
    private static boolean fine(String x) { return ALLOWED.contains(x); }
    private static boolean word(String x) { return x.matches("[a-z]+"); }
    private static void must(String x) { if (!ALLOWED.contains(x)) { throw new IllegalArgumentException("no"); } }
    private void sh(String c) throws Exception { Runtime.getRuntime().exec(c); }
    @GetMapping("/1") public void f1(@RequestParam String q) throws Exception { if (!ALLOWED.contains(q)) { throw new IllegalArgumentException("no"); }
        Runtime.getRuntime().exec(q); // NOT:CMDI inlist
    }
    @GetMapping("/2") public void f2(@RequestParam String q) throws Exception { if (NAMES.contains(q)) {
        Runtime.getRuntime().exec(q); // NOT:CMDI enter
    } }
    @GetMapping("/3") public void f3(@RequestParam String q) throws Exception { if (!RX.matcher(q).matches()) { throw new IllegalArgumentException("no"); }
        Runtime.getRuntime().exec(q); // NOT:CMDI rx
    }
    @GetMapping("/4") public void f4(@RequestParam String q) throws Exception { if (q.matches("[a-z]+")) {
        Runtime.getRuntime().exec(q); // NOT:CMDI rxenter
    } }
    @GetMapping("/5") public void f5(@RequestParam String q) throws Exception { if ("ls".equals(q) || "pwd".equals(q)) {
        Runtime.getRuntime().exec(q); // NOT:CMDI eqor
    } }
    @GetMapping("/6") public void f6(@RequestParam String q) throws Exception { if (!q.equals("ls") && !q.equals("pwd")) { return; }
        Runtime.getRuntime().exec(q); // NOT:CMDI neand
    }
    @GetMapping("/7") public void f7(@RequestParam String q) throws Exception {
        switch (q) {
            case "ls":
            case "pwd":
                Runtime.getRuntime().exec(q); // NOT:CMDI case
                break;
            default:
                throw new IllegalArgumentException("no");
        }
    }
    @GetMapping("/8") public void f8(@RequestParam String p) throws Exception { String q = ALLOWED.contains(p) ? p : "ls";
        Runtime.getRuntime().exec(q); // NOT:CMDI pick
    }
    @GetMapping("/9") public void f9(@RequestParam String q) throws Exception { if (!fine(q)) { return; }
        Runtime.getRuntime().exec(q); // NOT:CMDI helper
    }
    @GetMapping("/10") public void f10(@RequestParam String q) throws Exception { if (!word(q)) { return; }
        Runtime.getRuntime().exec(q); // NOT:CMDI helperrx
    }
    @GetMapping("/11") public void f11(@RequestParam String q) throws Exception { must(q);
        Runtime.getRuntime().exec(q); // NOT:CMDI must
    }
    @GetMapping("/12") public void f12(@RequestParam String q) throws Exception { boolean ok = ALLOWED.contains(q); if (!ok) { return; }
        Runtime.getRuntime().exec(q); // NOT:CMDI flag
    }
    @GetMapping("/13") public void f13(@RequestParam String q) throws Exception { if (q == null || !ALLOWED.contains(q)) { return; }
        Runtime.getRuntime().exec(q); // NOT:CMDI orreject
    }
    @GetMapping("/14") public void f14(@RequestParam String q) throws Exception { Preconditions.checkArgument(ALLOWED.contains(q), "no");
        Runtime.getRuntime().exec(q); // NOT:CMDI check
    }
    @GetMapping("/15") public void f15(@RequestParam String q) throws Exception { Assert.isTrue(ALLOWED.contains(q), "no");
        Runtime.getRuntime().exec(q); // NOT:CMDI assert
    }
    @GetMapping("/16") public void f16(@RequestParam String q) throws Exception { if (q != null && ALLOWED.contains(q)) {
        Runtime.getRuntime().exec(q); // NOT:CMDI andenter
    } }
    @GetMapping("/31") public void f31(@RequestParam String q, @RequestParam String p) throws Exception { if (!ALLOWED.contains(p)) { return; }
        Runtime.getRuntime().exec(q); // RUN:CMDI other
    }
    @GetMapping("/32") public void f32(@RequestParam String q) throws Exception {
        Runtime.getRuntime().exec(q); // RUN:CMDI late
        if (!ALLOWED.contains(q)) { throw new IllegalArgumentException("no"); }
    }
    @GetMapping("/33") public void f33(@RequestParam String q) throws Exception { if (!ALLOWED.contains(q)) { System.out.println("odd"); }
        Runtime.getRuntime().exec(q); // RUN:CMDI log
    }
    @GetMapping("/34") public void f34(@RequestParam String q) throws Exception { if (!Pattern.compile("[a-z]+").matcher(q).find()) { return; }
        Runtime.getRuntime().exec(q); // RUN:CMDI part
    }
    @GetMapping("/35") public void f35(@RequestParam String q) throws Exception { if (ALLOWED.contains(q)) { return; } else {
        Runtime.getRuntime().exec(q); // RUN:CMDI else
    } }
    @GetMapping("/36") public void f36(@RequestParam String q) throws Exception { if (ALLOWED.contains(q)) { return; }
        Runtime.getRuntime().exec(q); // RUN:CMDI reverse
    }
    @GetMapping("/37") public void f37(@RequestParam String q) throws Exception { if (q.equals("ls") || q.length() < 9) {
        Runtime.getRuntime().exec(q); // RUN:CMDI orlen
    } }
}
""",
    },
    'check_kt': {
        'build.gradle.kts': """plugins { id("org.springframework.boot") version "3.2.0" }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/main/kotlin/shop/Run.kt': """package shop
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
val ALLOWED = listOf("ls", "pwd")
val NAMES = setOf("ls", "pwd")
val RX = Regex("^[a-z]+$")
fun fine(x: String): Boolean = x in ALLOWED
fun word(x: String): Boolean { return x.matches(Regex("[a-z]+")) }
fun must(x: String) { if (x !in ALLOWED) throw IllegalArgumentException("no") }
@RestController
class Run {
    @GetMapping("/1") fun f1(@RequestParam q: String) { if (!ALLOWED.contains(q)) return
        Runtime.getRuntime().exec(q) // NOT:CMDI inlist
    }
    @GetMapping("/2") fun f2(@RequestParam q: String) { if (q in NAMES) {
        Runtime.getRuntime().exec(q) // NOT:CMDI enter
    } }
    @GetMapping("/3") fun f3(@RequestParam q: String) { if (!RX.matches(q)) throw IllegalArgumentException("no")
        Runtime.getRuntime().exec(q) // NOT:CMDI rx
    }
    @GetMapping("/4") fun f4(@RequestParam q: String) { if (q.matches(Regex("[a-z]+"))) {
        Runtime.getRuntime().exec(q) // NOT:CMDI rxenter
    } }
    @GetMapping("/5") fun f5(@RequestParam q: String) { if (q == "ls" || q == "pwd") {
        Runtime.getRuntime().exec(q) // NOT:CMDI eqor
    } }
    @GetMapping("/6") fun f6(@RequestParam q: String) { if (q != "ls" && q != "pwd") { return }
        Runtime.getRuntime().exec(q) // NOT:CMDI neand
    }
    @GetMapping("/7") fun f7(@RequestParam q: String) {
        when (q) {
            "ls", "pwd" -> {
                Runtime.getRuntime().exec(q) // NOT:CMDI case
            }
            else -> throw IllegalArgumentException("no")
        }
    }
    @GetMapping("/8") fun f8(@RequestParam p: String) { val q = if (p in ALLOWED) p else "ls"
        Runtime.getRuntime().exec(q) // NOT:CMDI pick
    }
    @GetMapping("/9") fun f9(@RequestParam q: String) { if (!fine(q)) return
        Runtime.getRuntime().exec(q) // NOT:CMDI helper
    }
    @GetMapping("/10") fun f10(@RequestParam q: String) { if (!word(q)) return
        Runtime.getRuntime().exec(q) // NOT:CMDI helperrx
    }
    @GetMapping("/11") fun f11(@RequestParam q: String) { must(q)
        Runtime.getRuntime().exec(q) // NOT:CMDI must
    }
    @GetMapping("/12") fun f12(@RequestParam q: String) { val ok = q in ALLOWED
        if (!ok) return
        Runtime.getRuntime().exec(q) // NOT:CMDI flag
    }
    @GetMapping("/13") fun f13(@RequestParam q: String?) { if (q == null || q !in ALLOWED) return
        Runtime.getRuntime().exec(q) // NOT:CMDI orreject
    }
    @GetMapping("/14") fun f14(@RequestParam q: String) { require(q in ALLOWED) { "no" }
        Runtime.getRuntime().exec(q) // NOT:CMDI require
    }
    @GetMapping("/15") fun f15(@RequestParam q: String) { val hit = ALLOWED.firstOrNull { it == q } ?: return
        Runtime.getRuntime().exec(hit) // NOT:CMDI find
    }
    @GetMapping("/16") fun f16(@RequestParam q: String?) { if (q != null && ALLOWED.contains(q)) {
        Runtime.getRuntime().exec(q) // NOT:CMDI andenter
    } }
    @GetMapping("/31") fun f31(@RequestParam q: String, @RequestParam p: String) { if (p !in ALLOWED) return
        Runtime.getRuntime().exec(q) // RUN:CMDI other
    }
    @GetMapping("/32") fun f32(@RequestParam q: String) {
        Runtime.getRuntime().exec(q) // RUN:CMDI late
        if (q !in ALLOWED) throw IllegalArgumentException("no")
    }
    @GetMapping("/33") fun f33(@RequestParam q: String) { if (q !in ALLOWED) { println("odd") }
        Runtime.getRuntime().exec(q) // RUN:CMDI log
    }
    @GetMapping("/34") fun f34(@RequestParam q: String) { if (!Regex("[a-z]+").containsMatchIn(q)) return
        Runtime.getRuntime().exec(q) // RUN:CMDI part
    }
    @GetMapping("/35") fun f35(@RequestParam q: String) { if (q in ALLOWED) { return } else {
        Runtime.getRuntime().exec(q) // RUN:CMDI else
    } }
    @GetMapping("/36") fun f36(@RequestParam q: String) { if (q in ALLOWED) return
        Runtime.getRuntime().exec(q) // RUN:CMDI reverse
    }
    @GetMapping("/37") fun f37(@RequestParam q: String) { if (q == "ls" || q.length < 9) {
        Runtime.getRuntime().exec(q) // RUN:CMDI orlen
    } }
}
""",
    },
    'check_php': {
        'composer.json': """{"name": "h/php"}""",
        'lib.php': """<?php
const ALLOWED = ['ls', 'pwd'];
$COLS = ['a' => 'ls', 'b' => 'pwd'];
function fine($x) { return in_array($x, ALLOWED, true); }
function word($x) { return preg_match('/^[a-z]+$/D', $x) === 1; }
function must($x) { if (!in_array($x, ALLOWED, true)) { throw new Exception('no'); } }
""",
        'p1.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED, true)) { die('no'); }
system($q); // NOT:CMDI inlist
""",
        'p2.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (in_array($q, ['ls', 'pwd'], true)) {
    system($q); // NOT:CMDI enter
}
""",
        'p3.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!preg_match('/^[a-z]+$/D', $q)) { die('no'); }
system($q); // NOT:CMDI rx
""",
        'p4.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (preg_match('/^[a-z]+$/D', $q)) {
    system($q); // NOT:CMDI rxenter
}
""",
        'p5.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if ($q === 'ls' || $q === 'pwd') {
    system($q); // NOT:CMDI eqor
}
""",
        'p6.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if ($q !== 'ls' && $q !== 'pwd') { die('no'); }
system($q); // NOT:CMDI neand
""",
        'p7.php': """<?php
require 'lib.php';
$q = $_GET['q'];
switch ($q) {
    case 'ls':
    case 'pwd':
        system($q); // NOT:CMDI case
        break;
    default:
        die('no');
}
""",
        'p8.php': """<?php
require 'lib.php';
$q = $_GET['q'];
$c = in_array($q, ALLOWED, true) ? $q : 'ls';
system($c); // NOT:CMDI pick
""",
        'p9.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!fine($q)) { die('no'); }
system($q); // NOT:CMDI helper
""",
        'p10.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!word($q)) { die('no'); }
system($q); // NOT:CMDI helperrx
""",
        'p11.php': """<?php
require 'lib.php';
$q = $_GET['q'];
must($q);
system($q); // NOT:CMDI must
""",
        'p12.php': """<?php
require 'lib.php';
$q = $_GET['q'];
$ok = in_array($q, ALLOWED, true);
if (!$ok) { die('no'); }
system($q); // NOT:CMDI flag
""",
        'p13.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (empty($q) || !in_array($q, ALLOWED, true)) { exit; }
system($q); // NOT:CMDI orreject
""",
        'p14.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!isset($COLS[$q])) { die('no'); }
system($q); // NOT:CMDI isset
""",
        'p15.php': """<?php
require 'lib.php';
$q = $_GET['q'];
foreach (ALLOWED as $a) {
    if ($a === $q) {
        system($q); // NOT:CMDI loop
    }
}
""",
        'p16.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (isset($q) && in_array($q, ALLOWED, true)) {
    system($q); // NOT:CMDI andenter
}
""",
        'p31.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($_GET['p'], ALLOWED, true)) { die('no'); }
system($q); // RUN:CMDI other
""",
        'p32.php': """<?php
require 'lib.php';
$q = $_GET['q'];
system($q); // RUN:CMDI late
if (!in_array($q, ALLOWED, true)) { die('no'); }
""",
        'p33.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED, true)) { error_log('odd'); }
system($q); // RUN:CMDI log
""",
        'p34.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!preg_match('/[a-z]+/', $q)) { die('no'); }
system($q); // RUN:CMDI part
""",
        'p35.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (in_array($q, ALLOWED, true)) { echo 'ok'; } else {
    system($q); // RUN:CMDI else
}
""",
        'p36.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (in_array($q, ALLOWED, true)) { exit; }
system($q); // RUN:CMDI reverse
""",
        'p37.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if ($q === 'ls' || strlen($q) < 9) {
    system($q); // RUN:CMDI orlen
}
""",
    },
    'check_go': {
        'go.mod': """module h
go 1.22
""",
        'main.go': """package main

import (
	"errors"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
)

var allowed = []string{"ls", "pwd"}
var names = map[string]bool{"ls": true, "pwd": true}
var rx = regexp.MustCompile(`^[a-z]+$`)

func fine(x string) bool { return slices.Contains(allowed, x) }
func word(x string) bool { return rx.MatchString(x) }
func must(x string) error {
	if !slices.Contains(allowed, x) {
		return errors.New("no")
	}
	return nil
}

func main() {
	http.HandleFunc("/1", f1)
	http.HandleFunc("/2", f2)
	http.HandleFunc("/3", f3)
	http.HandleFunc("/4", f4)
	http.HandleFunc("/5", f5)
	http.HandleFunc("/6", f6)
	http.HandleFunc("/7", f7)
	http.HandleFunc("/8", f8)
	http.HandleFunc("/9", f9)
	http.HandleFunc("/10", f10)
	http.HandleFunc("/11", f11)
	http.HandleFunc("/12", f12)
	http.HandleFunc("/13", f13)
	http.HandleFunc("/14", f14)
	http.HandleFunc("/15", f15)
	http.HandleFunc("/16", f16)
	http.HandleFunc("/31", f31)
	http.HandleFunc("/32", f32)
	http.HandleFunc("/33", f33)
	http.HandleFunc("/34", f34)
	http.HandleFunc("/35", f35)
	http.HandleFunc("/36", f36)
	http.HandleFunc("/37", f37)
	http.ListenAndServe(":8080", nil)
}

func f1(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !slices.Contains(allowed, q) {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI inlist
}

func f2(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if names[q] {
		exec.Command("sh", "-c", q).Run() // NOT:CMDI enter
	}
}

func f3(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !rx.MatchString(q) {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI rx
}

func f4(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if rx.MatchString(q) {
		exec.Command("sh", "-c", q).Run() // NOT:CMDI rxenter
	}
}

func f5(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "ls" || q == "pwd" {
		exec.Command("sh", "-c", q).Run() // NOT:CMDI eqor
	}
}

func f6(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q != "ls" && q != "pwd" {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI neand
}

func f7(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	switch q {
	case "ls", "pwd":
		exec.Command("sh", "-c", q).Run() // NOT:CMDI case
	default:
		http.Error(w, "no", 400)
	}
}

func f8(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if _, ok := names[q]; !ok {
		q = "ls"
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI pick
}

func f9(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !fine(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI helper
}

func f10(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !word(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI helperrx
}

func f11(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if err := must(q); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI must
}

func f12(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	ok := slices.Contains(allowed, q)
	if !ok {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI flag
}

func f13(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" || !slices.Contains(allowed, q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI orreject
}

func f14(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if _, ok := names[q]; !ok {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI okmap
}

func f15(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	for _, a := range allowed {
		if a == q {
			exec.Command("sh", "-c", q).Run() // NOT:CMDI loop
		}
	}
}

func f16(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q != "" && names[q] {
		exec.Command("sh", "-c", q).Run() // NOT:CMDI andenter
	}
}

func f31(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !slices.Contains(allowed, r.URL.Query().Get("p")) {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI other
}

func f32(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	exec.Command("sh", "-c", q).Run() // RUN:CMDI late
	if !slices.Contains(allowed, q) {
		return
	}
}

func f33(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !slices.Contains(allowed, q) {
		println("odd")
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI log
}

func f34(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if !regexp.MustCompile("[a-z]+").MatchString(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI part
}

func f35(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if names[q] {
		return
	} else {
		exec.Command("sh", "-c", q).Run() // RUN:CMDI else
	}
}

func f36(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if names[q] {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI reverse
}

func f37(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "ls" || len(q) < 9 {
		exec.Command("sh", "-c", q).Run() // RUN:CMDI orlen
	}
}
""",
    },
    'check_cs': {
        'h.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
""",
        'Run.cs': r"""using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("h")]
public class Run : ControllerBase
{
    private static readonly string[] Allowed = { "ls", "pwd" };
    private static readonly HashSet<string> Names = new() { "ls", "pwd" };
    private static readonly Regex Rx = new Regex("^[a-z]+$");
    private static bool Fine(string x) => Allowed.Contains(x);
    private static bool Word(string x) { return Regex.IsMatch(x, @"^[a-z]+\z"); }
    private static void Must(string x) { if (!Allowed.Contains(x)) throw new ArgumentException("no"); }
    [HttpGet("1")] public void F1(string q) { if (!Allowed.Contains(q)) throw new ArgumentException("no");
        Process.Start("sh", "-c " + q); // NOT:CMDI inlist
    }
    [HttpGet("2")] public void F2(string q) { if (Names.Contains(q)) {
        Process.Start("sh", "-c " + q); // NOT:CMDI enter
    } }
    [HttpGet("3")] public void F3(string q) { if (!Rx.IsMatch(q)) return;
        Process.Start("sh", "-c " + q); // NOT:CMDI rx
    }
    [HttpGet("4")] public void F4(string q) { if (Regex.IsMatch(q, @"^[a-z]+\z")) {
        Process.Start("sh", "-c " + q); // NOT:CMDI rxenter
    } }
    [HttpGet("5")] public void F5(string q) { if (q == "ls" || q == "pwd") {
        Process.Start("sh", "-c " + q); // NOT:CMDI eqor
    } }
    [HttpGet("6")] public void F6(string q) { if (q != "ls" && q != "pwd") { return; }
        Process.Start("sh", "-c " + q); // NOT:CMDI neand
    }
    [HttpGet("7")] public void F7(string q) {
        switch (q) {
            case "ls":
            case "pwd":
                Process.Start("sh", "-c " + q); // NOT:CMDI case
                break;
            default:
                throw new ArgumentException("no");
        }
    }
    [HttpGet("8")] public void F8(string p) { var q = Allowed.Contains(p) ? p : "ls";
        Process.Start("sh", "-c " + q); // NOT:CMDI pick
    }
    [HttpGet("9")] public void F9(string q) { if (!Fine(q)) return;
        Process.Start("sh", "-c " + q); // NOT:CMDI helper
    }
    [HttpGet("10")] public void F10(string q) { if (!Word(q)) return;
        Process.Start("sh", "-c " + q); // NOT:CMDI helperrx
    }
    [HttpGet("11")] public void F11(string q) { Must(q);
        Process.Start("sh", "-c " + q); // NOT:CMDI must
    }
    [HttpGet("12")] public void F12(string q) { var ok = Allowed.Contains(q); if (!ok) return;
        Process.Start("sh", "-c " + q); // NOT:CMDI flag
    }
    [HttpGet("13")] public void F13(string q) { if (string.IsNullOrEmpty(q) || !Allowed.Contains(q)) return;
        Process.Start("sh", "-c " + q); // NOT:CMDI orreject
    }
    [HttpGet("14")] public void F14(string q) { if (!Allowed.Any(a => a == q)) return;
        Process.Start("sh", "-c " + q); // NOT:CMDI any
    }
    [HttpGet("15")] public void F15(string q) { if (q is "ls" or "pwd") {
        Process.Start("sh", "-c " + q); // NOT:CMDI isor
    } }
    [HttpGet("16")] public void F16(string q) { if (q != null && Names.Contains(q)) {
        Process.Start("sh", "-c " + q); // NOT:CMDI andenter
    } }
    [HttpGet("31")] public void F31(string q, string p) { if (!Allowed.Contains(p)) return;
        Process.Start("sh", "-c " + q); // RUN:CMDI other
    }
    [HttpGet("32")] public void F32(string q) {
        Process.Start("sh", "-c " + q); // RUN:CMDI late
        if (!Allowed.Contains(q)) throw new ArgumentException("no");
    }
    [HttpGet("33")] public void F33(string q) { if (!Allowed.Contains(q)) { Console.WriteLine("odd"); }
        Process.Start("sh", "-c " + q); // RUN:CMDI log
    }
    [HttpGet("34")] public void F34(string q) { if (!Regex.IsMatch(q, "[a-z]+")) return;
        Process.Start("sh", "-c " + q); // RUN:CMDI part
    }
    [HttpGet("35")] public void F35(string q) { if (Allowed.Contains(q)) { return; } else {
        Process.Start("sh", "-c " + q); // RUN:CMDI else
    } }
    [HttpGet("36")] public void F36(string q) { if (Allowed.Contains(q)) return;
        Process.Start("sh", "-c " + q); // RUN:CMDI reverse
    }
    [HttpGet("37")] public void F37(string q) { if (q == "ls" || q.Length < 9) {
        Process.Start("sh", "-c " + q); // RUN:CMDI orlen
    } }
}
""",
    },
    'check_rb': {
        'Gemfile': """source "https://rubygems.org"
gem "sinatra"
""",
        'app.rb': r"""require 'sinatra'
ALLOWED = %w[ls pwd].freeze
NAMES = ['ls', 'pwd']
RX = /\A[a-z]+\z/
def fine?(x)
  ALLOWED.include?(x)
end
def word?(x)
  x.match?(/\A[a-z]+\z/)
end
def must(x)
  raise ArgumentError unless ALLOWED.include?(x)
end
get '/1' do
  q = params[:q]
  halt 400 unless ALLOWED.include?(q)
  system(q) # NOT:CMDI inlist
end
get '/2' do
  q = params[:q]
  if NAMES.include?(q)
    system(q) # NOT:CMDI enter
  end
end
get '/3' do
  q = params[:q]
  halt 400 unless RX.match?(q)
  system(q) # NOT:CMDI rx
end
get '/4' do
  q = params[:q]
  if q =~ /\A[a-z]+\z/
    system(q) # NOT:CMDI rxenter
  end
end
get '/5' do
  q = params[:q]
  if q == 'ls' || q == 'pwd'
    system(q) # NOT:CMDI eqor
  end
end
get '/6' do
  q = params[:q]
  if q != 'ls' && q != 'pwd'
    halt 400
  end
  system(q) # NOT:CMDI neand
end
get '/7' do
  q = params[:q]
  case q
  when 'ls', 'pwd'
    system(q) # NOT:CMDI case
  else
    halt 400
  end
end
get '/8' do
  q = ALLOWED.include?(params[:q]) ? params[:q] : 'ls'
  system(q) # NOT:CMDI pick
end
get '/9' do
  q = params[:q]
  halt 400 unless fine?(q)
  system(q) # NOT:CMDI helper
end
get '/10' do
  q = params[:q]
  return 'no' unless word?(q)
  system(q) # NOT:CMDI helperrx
end
get '/11' do
  q = params[:q]
  must(q)
  system(q) # NOT:CMDI must
end
get '/12' do
  q = params[:q]
  ok = ALLOWED.include?(q)
  halt 400 if !ok
  system(q) # NOT:CMDI flag
end
get '/13' do
  q = params[:q]
  halt 400 if q.nil? || !ALLOWED.include?(q)
  system(q) # NOT:CMDI orreject
end
get '/14' do
  q = params[:q]
  system(q) if ALLOWED.include?(q) # NOT:CMDI modif
end
get '/15' do
  q = params[:q]
  ALLOWED.each do |a|
    system(q) if a == q # NOT:CMDI loop
  end
end
get '/16' do
  q = params[:q]
  if q && ALLOWED.include?(q)
    system(q) # NOT:CMDI andenter
  end
end
get '/31' do
  q = params[:q]
  halt 400 unless ALLOWED.include?(params[:p])
  system(q) # RUN:CMDI other
end
get '/32' do
  q = params[:q]
  system(q) # RUN:CMDI late
  halt 400 unless ALLOWED.include?(q)
end
get '/33' do
  q = params[:q]
  puts 'odd' unless ALLOWED.include?(q)
  system(q) # RUN:CMDI log
end
get '/34' do
  q = params[:q]
  halt 400 unless q =~ /[a-z]+/
  system(q) # RUN:CMDI part
end
get '/35' do
  q = params[:q]
  if ALLOWED.include?(q)
    'ok'
  else
    system(q) # RUN:CMDI else
  end
end
get '/36' do
  q = params[:q]
  return 'ok' if ALLOWED.include?(q)
  system(q) # RUN:CMDI reverse
end
get '/37' do
  q = params[:q]
  if q == 'ls' || q.length < 9
    system(q) # RUN:CMDI orlen
  end
end
""",
    },
    'more_js': {
        'package.json': """{"name": "more_js", "dependencies": {"express": "4", "axios": "1", "mysql": "2"}}""",
        'rules.js': """const ALLOWED = ['ls', 'pwd'];
exports.known = (x) => ALLOWED.includes(x);
""",
        'runner.js': """const { exec } = require('child_process');
const ALLOWED = ['ls', 'pwd'];
exports.go = (c) => {
  exec(c); // NOT:CMDI passon
};
exports.checked = (c) => {
  if (!ALLOWED.includes(c)) throw new Error('no');
  exec(c); // NOT:CMDI inside
};
""",
        'app.js': """const express = require('express');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const { exec } = require('child_process');
const db = require('mysql').createConnection({});
const rules = require('./rules');
const runner = require('./runner');
const app = express();
const ALLOWED = ['ls', 'pwd'];
const HOSTS = ['api.example.com'];
const COLS = { a: 'ls', b: 'pwd' };
const BASE = '/data/app';
function isBad(x) { return !ALLOWED.includes(x); }
function must(x) {
  if (!ALLOWED.includes(x)) throw new Error('no');
}
function pick(x) {
  if (!ALLOWED.includes(x)) return 'ls';
  return x;
}
function clean(x) { return ALLOWED.includes(x) ? x : 'ls'; }
function shortEnough(x) { return x.length < 100; }
function onlyKnown(req, res, next) {
  if (!ALLOWED.includes(req.query.q)) return res.sendStatus(400);
  next();
}
app.get('/1', (req, res) => {
  if (!ALLOWED.includes(req.query.q)) return res.sendStatus(400);
  exec(req.query.q); // NOT:CMDI direct
});
app.get('/2', (req, res) => {
  if (!ALLOWED.includes(req.query.q)) return res.sendStatus(400);
  exec(req.query.r); // RUN:CMDI directother
});
app.get('/3', (req, res) => {
  let q = req.query.q;
  if (!ALLOWED.includes(q)) {
    q = 'ls';
  }
  exec(q); // NOT:CMDI default
});
app.get('/4', (req, res) => {
  let q = req.query.q;
  if (!ALLOWED.includes(q)) {
    q = req.query.p;
  }
  exec(q); // RUN:CMDI defaultother
});
app.get('/5', (req, res) => {
  let q = req.query.q;
  if (!ALLOWED.includes(q)) return res.sendStatus(400);
  q = q + req.query.p;
  exec(q); // RUN:CMDI reassign
});
app.get('/6', (req, res) => {
  const q = req.query.q;
  if (isBad(q)) return res.sendStatus(400);
  exec(q); // NOT:CMDI negative
});
app.get('/7', (req, res) => {
  const q = req.query.q;
  if (!isBad(q)) return res.sendStatus(400);
  exec(q); // RUN:CMDI negwrong
});
app.get('/8', (req, res) => {
  const q = req.query.q;
  if (!/^[a-z]+$/m.test(q)) return res.sendStatus(400);
  exec(q); // RUN:CMDI mflag
});
app.get('/9', (req, res) => {
  const f = req.query.f;
  if (f.includes('..')) return res.sendStatus(400);
  fs.readFile('/data/' + f, (e, d) => res.send('ok')); // NOT:PATH dotdot
});
app.get('/10', (req, res) => {
  const f = path.resolve(BASE, req.query.f);
  if (!f.startsWith(BASE + path.sep)) return res.sendStatus(400);
  fs.readFile(f, (e, d) => res.send('ok')); // NOT:PATH base
});
app.get('/11', (req, res) => {
  const f = BASE + '/' + req.query.f;
  if (!f.startsWith(BASE)) return res.sendStatus(400);
  fs.readFile(f, (e, d) => res.send('ok')); // RUN:PATH baseraw
});
app.get('/12', (req, res) => {
  const u = new URL(req.query.u);
  if (!HOSTS.includes(u.hostname)) return res.sendStatus(400);
  axios.get(u.href); // NOT:SSRF host
});
app.get('/13', (req, res) => {
  const u = req.query.u;
  const p = new URL(u);
  if (!HOSTS.includes(p.hostname)) return res.sendStatus(400);
  axios.get(u); // NOT:SSRF hostraw
});
app.get('/14', (req, res) => {
  const u = req.query.u;
  if (!u.startsWith('https://api.example.com/')) return res.sendStatus(400);
  axios.get(u); // NOT:SSRF prefix
});
app.get('/15', (req, res) => {
  const u = req.query.u;
  if (!u.startsWith('https://api.example.com')) return res.sendStatus(400);
  axios.get(u); // RUN:SSRF prefixopen
});
app.get('/16', (req, res) => {
  const u = new URL(req.query.u);
  if (!u.hostname.endsWith('.example.com')) return res.sendStatus(400);
  axios.get(u.href); // NOT:SSRF suffix
});
app.get('/17', (req, res) => {
  const u = req.query.u;
  if (!u.endsWith('.example.com')) return res.sendStatus(400);
  axios.get(u); // RUN:SSRF suffixraw
});
app.get('/18', (req, res) => {
  const u = req.query.u;
  if (!u.startsWith('https://')) return res.sendStatus(400);
  axios.get(u); // RUN:SSRF httpsonly
});
app.get('/19', (req, res) => {
  const n = req.query.n;
  if (!n.startsWith('/') || n.startsWith('//')) return res.sendStatus(400);
  res.redirect(n); // NOT:REDIRECT local
});
app.get('/20', (req, res) => {
  const d = req.query.d;
  if (!['asc', 'desc'].includes(d)) return res.sendStatus(400);
  db.query('SELECT * FROM t ORDER BY id ' + d); // NOT:SQLI order
});
app.get('/21', (req, res) => {
  const d = req.query.d === 'desc' ? 'desc' : 'asc';
  db.query('SELECT * FROM t ORDER BY id ' + d); // NOT:SQLI orderpick
});
app.get('/22', (req, res) => {
  const q = req.query.q;
  if (!rules.known(q)) return res.sendStatus(400);
  exec(q); // NOT:CMDI filehelper
});
app.get('/23', (req, res) => {
  for (const q of req.body.list) {
    if (!ALLOWED.includes(q)) continue;
    exec(q); // NOT:CMDI loop
  }
});
app.get('/24', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.includes(q)) return res.sendStatus(400);
  setTimeout(() => {
    exec(q); // NOT:CMDI callback
  }, 10);
});
app.get('/25', (req, res) => {
  const q = req.query.q;
  if (typeof q !== 'string') return res.sendStatus(400);
  exec(q); // RUN:CMDI typeof
});
app.get('/26', (req, res) => {
  const q = req.query.q;
  if (q.length > 100) return res.sendStatus(400);
  exec(q); // RUN:CMDI long
});
app.get('/27', (req, res) => {
  const q = req.query.q;
  if (!q) return res.sendStatus(400);
  exec(q); // RUN:CMDI missing
});
app.get('/28', (req, res) => {
  const q = req.query.q;
  if (ALLOWED.includes(q) === false) return res.sendStatus(400);
  exec(q); // NOT:CMDI isfalse
});
app.get('/29', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.some((a) => q.startsWith(a))) return res.sendStatus(400);
  exec(q); // RUN:CMDI someprefix
});
app.get('/30', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.some((a) => a === q)) return res.sendStatus(400);
  exec(q); // NOT:CMDI some
});
app.get('/31', (req, res) => {
  const q = req.query.q;
  if (!COLS[q]) return res.sendStatus(400);
  exec(COLS[q]); // NOT:CMDI map
});
app.get('/32', (req, res) => {
  const q = req.query.q;
  if (!COLS.hasOwnProperty(q)) return res.sendStatus(400);
  exec(q); // NOT:CMDI mapkey
});
app.get('/33', (req, res) => {
  const q = req.query.q;
  if (q.includes(';')) return res.sendStatus(400);
  exec(q); // RUN:CMDI chars
});
app.get('/34', (req, res) => {
  const q = req.query.q;
  if (/[^a-z0-9]/.test(q)) return res.sendStatus(400);
  exec(q); // NOT:CMDI nonword
});
app.get('/35', (req, res) => {
  const o = req.body;
  if (!ALLOWED.includes(o.cmd)) return res.sendStatus(400);
  exec(o.cmd); // NOT:CMDI field
});
app.get('/36', (req, res) => {
  const o = req.body;
  if (!ALLOWED.includes(o.cmd)) return res.sendStatus(400);
  exec(o.arg); // RUN:CMDI fieldother
});
app.get('/37', (req, res) => {
  const { cmd } = req.body;
  if (!ALLOWED.includes(cmd)) return res.sendStatus(400);
  exec(cmd); // NOT:CMDI destructured
});
app.get('/38', (req, res) => {
  exec(pick(req.query.q)); // NOT:CMDI picker
});
app.get('/39', (req, res) => {
  exec(clean(req.query.q)); // NOT:CMDI cleaner
});
app.get('/40', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.includes(q)) return res.sendStatus(400);
  runner.go(q);
});
app.get('/41', (req, res) => {
  runner.checked(req.query.q);
});
app.get('/42', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.includes(q)) {
    console.log('odd');
  }
  exec(q); // RUN:CMDI noleave
});
app.get('/43', (req, res) => {
  const q = req.query.q;
  let ok = false;
  for (const a of ALLOWED) {
    if (a === q) ok = true;
  }
  if (!ok) return res.sendStatus(400);
  exec(q); // NOT:CMDI found
});
app.get('/44', (req, res) => {
  const q = req.query.q;
  try {
    must(q);
  } catch (e) {
    return res.sendStatus(400);
  }
  exec(q); // NOT:CMDI trycatch
});
app.get('/45', (req, res) => {
  const q = req.query.q;
  try {
    must(q);
  } catch (e) {
    console.log(e);
  }
  exec(q); // RUN:CMDI tryon
});
app.get('/46', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.includes(q)) {
    res.sendStatus(400);
  } else {
    exec(q); // NOT:CMDI elsebranch
  }
});
app.get('/47', (req, res) => {
  const q = req.query.q;
  if (q === undefined) {
    res.sendStatus(400);
  } else if (ALLOWED.includes(q)) {
    exec(q); // NOT:CMDI elseif
  }
});
app.get('/49', (req, res) => {
  const q = req.query.q;
  if (!ALLOWED.includes(q)) {
    return res.send('<b>no ' + q + '</b>'); // RUN:XSS reflect
  }
  res.end();
});
app.get('/50', (req, res) => {
  const id = Number(req.query.id);
  if (!Number.isInteger(id)) return res.sendStatus(400);
  db.query('SELECT * FROM t WHERE id = ' + id); // NOT:SQLI intonly
});
app.get('/51', (req, res) => {
  const id = req.query.id;
  if (isNaN(id)) return res.sendStatus(400);
  db.query('SELECT * FROM t WHERE id = ' + id); // NOT:SQLI isnan
});
app.get('/52', (req, res) => {
  const q = req.query.q;
  if (!shortEnough(q)) return res.sendStatus(400);
  exec(q); // RUN:CMDI lenonly
});
app.get('/mw', onlyKnown, (req, res) => {
  exec(req.query.q); // NOT:CMDI mw
  res.end();
});
app.listen(3000);
""",
    },
    'more_py': {
        'requirements.txt': """flask==3.0
requests
""",
        'rules.py': """ALLOWED = ("ls", "pwd")


def known(x):
    return x in ALLOWED
""",
        'store.py': """import sqlite3
db = sqlite3.connect('a.db').cursor()
""",
        'runner.py': """import os
ALLOWED = ("ls", "pwd")


def go(c):
    os.system(c)  # NOT:CMDI passon


def checked(c):
    if c not in ALLOWED:
        raise ValueError('no')
    os.system(c)  # NOT:CMDI inside
""",
        'app.py': """import os
import re
import uuid
from functools import wraps
from urllib.parse import urlparse
import requests
from flask import Flask, abort, request
import rules
import runner
from store import db
app = Flask(__name__)
ALLOWED = ("ls", "pwd")
HOSTS = {"api.example.com"}
COLS = {"a": "ls", "b": "pwd"}
BASE = "/data/app"


def is_bad(x):
    return x not in ALLOWED


def pick(x):
    if x not in ALLOWED:
        return "ls"
    return x


def clean(x):
    return x if x in ALLOWED else "ls"


def short_enough(x):
    return len(x) < 100


@app.route('/1')
def f1():
    if request.args['q'] not in ALLOWED:
        abort(400)
    os.system(request.args['q']) # NOT:CMDI direct
    return 'ok'


@app.route('/2')
def f2():
    if request.args['q'] not in ALLOWED:
        abort(400)
    os.system(request.args['r']) # RUN:CMDI directother
    return 'ok'


@app.route('/3')
def f3():
    q = request.args.get('q')
    if q not in ALLOWED:
        q = 'ls'
    os.system(q) # NOT:CMDI default
    return 'ok'


@app.route('/4')
def f4():
    q = request.args.get('q')
    if q not in ALLOWED:
        q = request.args.get('p')
    os.system(q) # RUN:CMDI defaultother
    return 'ok'


@app.route('/5')
def f5():
    q = request.args.get('q')
    if q not in ALLOWED:
        abort(400)
    q = q + request.args.get('p')
    os.system(q) # RUN:CMDI reassign
    return 'ok'


@app.route('/6')
def f6():
    q = request.args.get('q')
    if is_bad(q):
        abort(400)
    os.system(q) # NOT:CMDI negative
    return 'ok'


@app.route('/7')
def f7():
    q = request.args.get('q')
    if not is_bad(q):
        abort(400)
    os.system(q) # RUN:CMDI negwrong
    return 'ok'


@app.route('/8')
def f8():
    q = request.args.get('q')
    if not re.match(r'^[a-z]+$', q, re.M):
        abort(400)
    os.system(q) # RUN:CMDI mflag
    return 'ok'


@app.route('/9')
def f9():
    q = request.args.get('q')
    if not re.match(r'[a-z]+', q):
        abort(400)
    os.system(q) # RUN:CMDI matchopen
    return 'ok'


@app.route('/10')
def f10():
    q = request.args.get('q')
    if not re.fullmatch(r'[a-z]+', q):
        abort(400)
    os.system(q) # NOT:CMDI fullmatch
    return 'ok'


@app.route('/11')
def f11():
    f = request.args.get('f')
    if '..' in f:
        abort(400)
    open('/data/' + f).read() # NOT:PATH dotdot
    return 'ok'


@app.route('/12')
def f12():
    f = os.path.realpath(os.path.join(BASE, request.args['f']))
    if not f.startswith(BASE + os.sep):
        abort(400)
    open(f).read() # NOT:PATH base
    return 'ok'


@app.route('/13')
def f13():
    f = os.path.join(BASE, request.args['f'])
    if not f.startswith(BASE):
        abort(400)
    open(f).read() # RUN:PATH baseraw
    return 'ok'


@app.route('/14')
def f14():
    u = request.args.get('u')
    if urlparse(u).hostname not in HOSTS:
        abort(400)
    requests.get(u) # NOT:SSRF host
    return 'ok'


@app.route('/15')
def f15():
    u = request.args.get('u')
    p = urlparse(u)
    if p.netloc not in HOSTS:
        abort(400)
    requests.get(u) # NOT:SSRF hostvar
    return 'ok'


@app.route('/16')
def f16():
    u = request.args.get('u')
    if not u.startswith('https://api.example.com/'):
        abort(400)
    requests.get(u) # NOT:SSRF prefix
    return 'ok'


@app.route('/17')
def f17():
    u = request.args.get('u')
    if not u.startswith('https://api.example.com'):
        abort(400)
    requests.get(u) # RUN:SSRF prefixopen
    return 'ok'


@app.route('/18')
def f18():
    u = request.args.get('u')
    if not u.startswith(('http://', 'https://')):
        abort(400)
    requests.get(u) # RUN:SSRF httpsonly
    return 'ok'


@app.route('/19')
def f19():
    d = request.args.get('d')
    if d not in ('asc', 'desc'):
        abort(400)
    db.execute('SELECT * FROM t ORDER BY id ' + d) # NOT:SQLI order
    return 'ok'


@app.route('/20')
def f20():
    d = request.args.get('d')
    if d.lower() not in ('asc', 'desc'):
        abort(400)
    db.execute('SELECT * FROM t ORDER BY id ' + d) # NOT:SQLI orderlower
    return 'ok'


@app.route('/21')
def f21():
    q = request.args.get('q')
    if not rules.known(q):
        abort(400)
    os.system(q) # NOT:CMDI filehelper
    return 'ok'


@app.route('/22')
def f22():
    for q in request.args.getlist('q'):
        if q not in ALLOWED:
            continue
        os.system(q) # NOT:CMDI loop
    return 'ok'


@app.route('/23')
def f23():
    q = request.args.get('q')
    if not isinstance(q, str):
        abort(400)
    os.system(q) # RUN:CMDI typeof
    return 'ok'


@app.route('/24')
def f24():
    q = request.args.get('q')
    if len(q) > 100:
        abort(400)
    os.system(q) # RUN:CMDI long
    return 'ok'


@app.route('/25')
def f25():
    q = request.args.get('q')
    if not q:
        abort(400)
    os.system(q) # RUN:CMDI missing
    return 'ok'


@app.route('/26')
def f26():
    q = request.args.get('q')
    if q is None:
        abort(400)
    os.system(q) # RUN:CMDI isnone
    return 'ok'


@app.route('/27')
def f27():
    q = request.args.get('q')
    if not any(q.startswith(a) for a in ALLOWED):
        abort(400)
    os.system(q) # RUN:CMDI someprefix
    return 'ok'


@app.route('/28')
def f28():
    q = request.args.get('q')
    if not any(q == a for a in ALLOWED):
        abort(400)
    os.system(q) # NOT:CMDI some
    return 'ok'


@app.route('/29')
def f29():
    q = request.args.get('q')
    if q not in COLS:
        abort(400)
    os.system(COLS[q]) # NOT:CMDI map
    return 'ok'


@app.route('/30')
def f30():
    q = request.args.get('q')
    if q not in COLS:
        abort(400)
    os.system(q) # NOT:CMDI mapkey
    return 'ok'


@app.route('/31')
def f31():
    q = request.args.get('q')
    if COLS.get(q) is None:
        abort(400)
    os.system(q) # NOT:CMDI mapget
    return 'ok'


@app.route('/32')
def f32():
    q = request.args.get('q')
    if ';' in q:
        abort(400)
    os.system(q) # RUN:CMDI chars
    return 'ok'


@app.route('/33')
def f33():
    q = request.args.get('q')
    if re.search(r'[^a-z0-9]', q):
        abort(400)
    os.system(q) # NOT:CMDI nonword
    return 'ok'


@app.route('/34')
def f34():
    o = request.get_json()
    if o['cmd'] not in ALLOWED:
        abort(400)
    os.system(o['cmd']) # NOT:CMDI field
    return 'ok'


@app.route('/35')
def f35():
    o = request.get_json()
    if o['cmd'] not in ALLOWED:
        abort(400)
    os.system(o['arg']) # RUN:CMDI fieldother
    return 'ok'


@app.route('/36')
def f36():
    os.system(pick(request.args['q'])) # NOT:CMDI picker
    return 'ok'


@app.route('/37')
def f37():
    os.system(clean(request.args['q'])) # NOT:CMDI cleaner
    return 'ok'


@app.route('/38')
def f38():
    q = request.args.get('q')
    if q not in ALLOWED:
        abort(400)
    runner.go(q)
    return 'ok'


@app.route('/39')
def f39():
    runner.checked(request.args.get('q'))
    return 'ok'


@app.route('/40')
def f40():
    q = request.args.get('q')
    if q not in ALLOWED:
        print('odd')
    os.system(q) # RUN:CMDI noleave
    return 'ok'


@app.route('/41')
def f41():
    q = request.args.get('q')
    ok = False
    for a in ALLOWED:
        if a == q:
            ok = True
    if not ok:
        abort(400)
    os.system(q) # NOT:CMDI found
    return 'ok'


@app.route('/42')
def f42():
    i = request.args.get('id')
    int(i)
    db.execute('SELECT * FROM t WHERE id = ' + i) # NOT:SQLI intparse
    return 'ok'


@app.route('/43')
def f43():
    i = request.args.get('id')
    try:
        int(i)
    except ValueError:
        abort(400)
    db.execute('SELECT * FROM t WHERE id = ' + i) # NOT:SQLI tryint
    return 'ok'


@app.route('/44')
def f44():
    i = request.args.get('id')
    try:
        int(i)
    except ValueError:
        pass
    db.execute('SELECT * FROM t WHERE id = ' + i) # RUN:SQLI tryon
    return 'ok'


@app.route('/45')
def f45():
    i = request.args.get('id')
    try:
        uuid.UUID(i)
    except ValueError:
        return 'no', 400
    db.execute(f"SELECT * FROM t WHERE id = '{i}'") # NOT:SQLI tryuuid
    return 'ok'


@app.route('/46')
def f46():
    q = request.args.get('q')
    if q not in ALLOWED:
        abort(400)
    else:
        os.system(q) # NOT:CMDI elsebranch
    return 'ok'


@app.route('/47')
def f47():
    q = request.args.get('q')
    if q is None:
        abort(400)
    elif q in ALLOWED:
        os.system(q) # NOT:CMDI elif
    return 'ok'


@app.route('/48')
def f48():
    if (q := request.args.get('q')) not in ALLOWED:
        abort(400)
    os.system(q) # NOT:CMDI walrus
    return 'ok'


@app.route('/49')
def f49():
    q = request.args.get('q')
    if q not in ALLOWED:
        return '<b>no ' + q + '</b>' # RUN:XSS reflect
    return 'ok'
    return 'ok'


@app.route('/50')
def f50():
    i = request.args.get('id')
    if not i.isdigit():
        abort(400)
    db.execute('SELECT * FROM t WHERE id = ' + i) # NOT:SQLI isdigit
    return 'ok'


@app.route('/51')
def f51():
    q = request.args.get('q')
    if not short_enough(q):
        abort(400)
    os.system(q) # RUN:CMDI lenonly
    return 'ok'


@app.route('/52')
def f52():
    q = request.args.get('q')
    if not set(q) <= set('abcdef'):
        abort(400)
    os.system(q) # NOT:CMDI setissub
    return 'ok'


def only_known(fn):
    @wraps(fn)
    def inner(*a, **k):
        if request.args['q'] not in ALLOWED:
            abort(400)
        return fn(*a, **k)
    return inner


@app.route('/deco')
@only_known
def deco():
    os.system(request.args['q'])  # NOT:CMDI deco
    return 'ok'
""",
    },
    'more_java': {
        'pom.xml': """<project><artifactId>j</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/shop/Kind.java': """package shop;
public enum Kind { ls, pwd }
""",
        'src/main/java/shop/Order.java': """package shop;
public class Order {
    private String cmd;
    private String arg;
    public String getCmd() { return cmd; }
    public String getArg() { return arg; }
    public void setCmd(String c) { this.cmd = c; }
    public void setArg(String a) { this.arg = a; }
}
""",
        'src/main/java/shop/Rules.java': """package shop;
import java.util.*;
public class Rules {
    private static final List<String> ALLOWED = List.of("ls", "pwd");
    public static boolean isBad(String x) { return !ALLOWED.contains(x); }
    public static boolean shortEnough(String x) { return x.length() < 100; }
    public static String pick(String x) {
        if (!ALLOWED.contains(x)) return "ls";
        return x;
    }
    public static String clean(String x) { return ALLOWED.contains(x) ? x : "ls"; }
}
""",
        'src/main/java/shop/Run.java': """package shop;

import java.io.*;
import java.net.*;
import java.sql.*;
import java.util.*;
import java.util.regex.*;
import javax.servlet.http.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.web.bind.annotation.*;

@RestController
public class Run {
    private static final List<String> ALLOWED = List.of("ls", "pwd");
    private static final Set<String> HOSTS = Set.of("api.example.com");
    private static final Map<String, String> COLS = Map.of("a", "ls", "b", "pwd");
    private static final Pattern WORD = Pattern.compile("[a-z]+");
    private static final String BASE = "/data/app";
    private final ObjectMapper mapper = new ObjectMapper();
    private Statement st;

    @GetMapping("/1")
    public void f1(HttpServletRequest req) throws Exception {
        if (!ALLOWED.contains(req.getParameter("q"))) { throw new IllegalArgumentException(); }
        Runtime.getRuntime().exec(req.getParameter("q")); // NOT:CMDI direct
    }

    @GetMapping("/2")
    public void f2(HttpServletRequest req) throws Exception {
        if (!ALLOWED.contains(req.getParameter("q"))) { throw new IllegalArgumentException(); }
        Runtime.getRuntime().exec(req.getParameter("r")); // RUN:CMDI directother
    }

    @GetMapping("/3")
    public void f3(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!ALLOWED.contains(q)) {
            q = "ls";
        }
        Runtime.getRuntime().exec(q); // NOT:CMDI default
    }

    @GetMapping("/4")
    public void f4(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!ALLOWED.contains(q)) {
            q = req.getParameter("p");
        }
        Runtime.getRuntime().exec(q); // RUN:CMDI defaultother
    }

    @GetMapping("/5")
    public void f5(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!ALLOWED.contains(q)) return;
        q = q + req.getParameter("p");
        Runtime.getRuntime().exec(q); // RUN:CMDI reassign
    }

    @GetMapping("/6")
    public void f6(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (Rules.isBad(q)) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI negative
    }

    @GetMapping("/7")
    public void f7(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!Rules.isBad(q)) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI negwrong
    }

    @GetMapping("/8")
    public void f8(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!WORD.matcher(q).find()) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI find
    }

    @GetMapping("/9")
    public void f9(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!WORD.matcher(q).matches()) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI matches
    }

    @GetMapping("/10")
    public void f10(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!q.matches("[a-z]+")) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI strmatches
    }

    @GetMapping("/11")
    public void f11(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("..")) return;
        new FileInputStream("/data/" + f); // NOT:PATH dotdot
    }

    @GetMapping("/12")
    public void f12(HttpServletRequest req) throws Exception {
        File f = new File(BASE, req.getParameter("f"));
        String real = f.getCanonicalPath();
        if (!real.startsWith(BASE + "/")) return;
        new FileInputStream(real); // NOT:PATH base
    }

    @GetMapping("/13")
    public void f13(HttpServletRequest req) throws Exception {
        String f = BASE + "/" + req.getParameter("f");
        if (!f.startsWith(BASE)) return;
        new FileInputStream(f); // RUN:PATH baseraw
    }

    @GetMapping("/14")
    public void f14(HttpServletRequest req) throws Exception {
        URL u = new URL(req.getParameter("u"));
        if (!HOSTS.contains(u.getHost())) return;
        u.openStream(); // NOT:SSRF host
    }

    @GetMapping("/15")
    public void f15(HttpServletRequest req) throws Exception {
        String s = req.getParameter("u");
        URI u = URI.create(s);
        if (!HOSTS.contains(u.getHost())) return;
        new URL(s).openStream(); // NOT:SSRF hostraw
    }

    @GetMapping("/16")
    public void f16(HttpServletRequest req) throws Exception {
        String s = req.getParameter("u");
        if (!s.startsWith("https://api.example.com/")) return;
        new URL(s).openStream(); // NOT:SSRF prefix
    }

    @GetMapping("/17")
    public void f17(HttpServletRequest req) throws Exception {
        String s = req.getParameter("u");
        if (!s.startsWith("https://api.example.com")) return;
        new URL(s).openStream(); // RUN:SSRF prefixopen
    }

    @GetMapping("/18")
    public void f18(HttpServletRequest req) throws Exception {
        String d = req.getParameter("d");
        if (!"asc".equals(d) && !"desc".equals(d)) return;
        st.executeQuery("SELECT * FROM t ORDER BY id " + d); // NOT:SQLI order
    }

    @GetMapping("/19")
    public void f19(HttpServletRequest req) throws Exception {
        String d = "desc".equalsIgnoreCase(req.getParameter("d")) ? "desc" : "asc";
        st.executeQuery("SELECT * FROM t ORDER BY id " + d); // NOT:SQLI orderpick
    }

    @GetMapping("/20")
    public void f20(HttpServletRequest req) throws Exception {
        for (String q : req.getParameterValues("q")) {
            if (!ALLOWED.contains(q)) continue;
            Runtime.getRuntime().exec(q); // NOT:CMDI loop
        }
    }

    @GetMapping("/21")
    public void f21(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (q.length() > 100) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI long
    }

    @GetMapping("/22")
    public void f22(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (q == null || q.isEmpty()) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI missing
    }

    @GetMapping("/23")
    public void f23(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (ALLOWED.stream().noneMatch(a -> a.equals(q))) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI anymatch
    }

    @GetMapping("/24")
    public void f24(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!ALLOWED.stream().anyMatch(q::equals)) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI anyref
    }

    @GetMapping("/25")
    public void f25(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (ALLOWED.stream().noneMatch(a -> q.startsWith(a))) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI anyprefix
    }

    @GetMapping("/26")
    public void f26(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!COLS.containsKey(q)) return;
        Runtime.getRuntime().exec(COLS.get(q)); // NOT:CMDI map
    }

    @GetMapping("/27")
    public void f27(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!COLS.containsKey(q)) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI mapkey
    }

    @GetMapping("/28")
    public void f28(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (COLS.get(q) == null) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI mapget
    }

    @GetMapping("/29")
    public void f29(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (q.contains(";")) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI chars
    }

    @GetMapping("/30")
    public void f30(HttpServletRequest req) throws Exception {
        String i = req.getParameter("id");
        Integer.parseInt(i);
        st.executeQuery("SELECT * FROM t WHERE id = " + i); // NOT:SQLI intparse
    }

    @GetMapping("/31")
    public void f31(HttpServletRequest req) throws Exception {
        String i = req.getParameter("id");
        try {
            Long.parseLong(i);
        } catch (NumberFormatException e) {
            return;
        }
        st.executeQuery("SELECT * FROM t WHERE id = " + i); // NOT:SQLI tryint
    }

    @GetMapping("/32")
    public void f32(HttpServletRequest req) throws Exception {
        String i = req.getParameter("id");
        try {
            Long.parseLong(i);
        } catch (NumberFormatException e) {
            e.printStackTrace();
        }
        st.executeQuery("SELECT * FROM t WHERE id = " + i); // RUN:SQLI tryon
    }

    @GetMapping("/33")
    public void f33(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        Kind.valueOf(q);
        Runtime.getRuntime().exec(q); // NOT:CMDI enumof
    }

    @GetMapping("/34")
    public void f34(HttpServletRequest req) throws Exception {
        Runtime.getRuntime().exec(Rules.pick(req.getParameter("q"))); // NOT:CMDI picker
    }

    @GetMapping("/35")
    public void f35(HttpServletRequest req) throws Exception {
        Runtime.getRuntime().exec(Rules.clean(req.getParameter("q"))); // NOT:CMDI cleaner
    }

    @GetMapping("/36")
    public void f36(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!ALLOWED.contains(q)) {
            System.out.println("odd");
        }
        Runtime.getRuntime().exec(q); // RUN:CMDI noleave
    }

    @GetMapping("/37")
    public void f37(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        boolean ok = false;
        for (String a : ALLOWED) {
            if (a.equals(q)) { ok = true; }
        }
        if (!ok) return;
        Runtime.getRuntime().exec(q); // NOT:CMDI found
    }

    @GetMapping("/38")
    public void f38(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!ALLOWED.contains(q)) {
            return;
        } else {
            Runtime.getRuntime().exec(q); // NOT:CMDI elsebranch
        }
    }

    @GetMapping("/39")
    public void f39(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!Rules.shortEnough(q)) return;
        Runtime.getRuntime().exec(q); // RUN:CMDI lenonly
    }

    @GetMapping("/40")
    public void f40(HttpServletRequest req) throws Exception {
        Order o = mapper.readValue(req.getInputStream(), Order.class);
        if (!ALLOWED.contains(o.getCmd())) return;
        Runtime.getRuntime().exec(o.getCmd()); // NOT:CMDI getter
    }

    @GetMapping("/41")
    public void f41(HttpServletRequest req) throws Exception {
        Order o = mapper.readValue(req.getInputStream(), Order.class);
        if (!ALLOWED.contains(o.getCmd())) return;
        Runtime.getRuntime().exec(o.getArg()); // RUN:CMDI getterother
    }

    @GetMapping("/42")
    public void f42(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        switch (q) {
            case "ls":
            case "pwd":
                break;
            default:
                return;
        }
        Runtime.getRuntime().exec(q); // NOT:CMDI switchret
    }

}
""",
    },
    'more_kt': {
        'build.gradle.kts': """plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/main/kotlin/shop/Run.kt': """package shop

import java.io.*
import java.net.*
import java.sql.Statement
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

val ALLOWED = listOf("ls", "pwd")
val HOSTS = setOf("api.example.com")
val COLS = mapOf("a" to "ls", "b" to "pwd")
val WORD = Regex("[a-z]+")
const val BASE = "/data/app"
fun isBad(x: String): Boolean = x !in ALLOWED
fun pick(x: String): String {
    if (x !in ALLOWED) return "ls"
    return x
}
fun clean(x: String): String = if (x in ALLOWED) x else "ls"

@RestController
class Run(private val st: Statement) {
    @GetMapping("/1")
    fun f1(req: HttpServletRequest) {
        if (req.getParameter("q") !in ALLOWED) return
        Runtime.getRuntime().exec(req.getParameter("q")) // NOT:CMDI direct
    }

    @GetMapping("/2")
    fun f2(req: HttpServletRequest) {
        if (req.getParameter("q") !in ALLOWED) return
        Runtime.getRuntime().exec(req.getParameter("r")) // RUN:CMDI directother
    }

    @GetMapping("/3")
    fun f3(req: HttpServletRequest) {
        var q = req.getParameter("q")
        if (q !in ALLOWED) {
            q = "ls"
        }
        Runtime.getRuntime().exec(q) // NOT:CMDI default
    }

    @GetMapping("/4")
    fun f4(req: HttpServletRequest) {
        var q = req.getParameter("q")
        if (q !in ALLOWED) {
            q = req.getParameter("p")
        }
        Runtime.getRuntime().exec(q) // RUN:CMDI defaultother
    }

    @GetMapping("/5")
    fun f5(req: HttpServletRequest) {
        var q = req.getParameter("q")
        if (q !in ALLOWED) return
        q = q + req.getParameter("p")
        Runtime.getRuntime().exec(q) // RUN:CMDI reassign
    }

    @GetMapping("/6")
    fun f6(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (isBad(q)) return
        Runtime.getRuntime().exec(q) // NOT:CMDI negative
    }

    @GetMapping("/7")
    fun f7(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (!isBad(q)) return
        Runtime.getRuntime().exec(q) // RUN:CMDI negwrong
    }

    @GetMapping("/8")
    fun f8(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (!WORD.containsMatchIn(q)) return
        Runtime.getRuntime().exec(q) // RUN:CMDI containsmatch
    }

    @GetMapping("/9")
    fun f9(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (!q.matches(WORD)) return
        Runtime.getRuntime().exec(q) // NOT:CMDI matches
    }

    @GetMapping("/10")
    fun f10(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (q matches WORD) {
            Runtime.getRuntime().exec(q) // NOT:CMDI infix
        }
    }

    @GetMapping("/11")
    fun f11(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("..")) return
        FileInputStream("/data/" + f) // NOT:PATH dotdot
    }

    @GetMapping("/12")
    fun f12(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (".." in f) return
        FileInputStream("/data/" + f) // NOT:PATH dotin
    }

    @GetMapping("/13")
    fun f13(req: HttpServletRequest) {
        val real = File(BASE, req.getParameter("f")).canonicalPath
        if (!real.startsWith(BASE + "/")) return
        FileInputStream(real) // NOT:PATH base
    }

    @GetMapping("/14")
    fun f14(req: HttpServletRequest) {
        val u = URL(req.getParameter("u"))
        if (u.host !in HOSTS) return
        u.openStream() // NOT:SSRF host
    }

    @GetMapping("/15")
    fun f15(req: HttpServletRequest) {
        val s = req.getParameter("u")
        if (!s.startsWith("https://api.example.com")) return
        URL(s).openStream() // RUN:SSRF prefixopen
    }

    @GetMapping("/16")
    fun f16(req: HttpServletRequest) {
        val s = req.getParameter("u")
        if (!s.startsWith("https://api.example.com/")) return
        URL(s).openStream() // NOT:SSRF prefix
    }

    @GetMapping("/17")
    fun f17(req: HttpServletRequest) {
        val d = req.getParameter("d")
        if (d != "asc" && d != "desc") return
        st.executeQuery("SELECT * FROM t ORDER BY id $d") // NOT:SQLI order
    }

    @GetMapping("/18")
    fun f18(req: HttpServletRequest) {
        val d = when (req.getParameter("d")) {
            "desc" -> "desc"
            else -> "asc"
        }
        st.executeQuery("SELECT * FROM t ORDER BY id $d") // NOT:SQLI orderwhen
    }

    @GetMapping("/19")
    fun f19(req: HttpServletRequest) {
        val q = req.getParameter("q")
        when {
            q in ALLOWED -> Runtime.getRuntime().exec(q) // NOT:CMDI whenarm
            else -> return
        }
    }

    @GetMapping("/20")
    fun f20(req: HttpServletRequest) {
        val q = ALLOWED.firstOrNull { it == req.getParameter("q") } ?: return
        Runtime.getRuntime().exec(q) // NOT:CMDI elvis
    }

    @GetMapping("/21")
    fun f21(req: HttpServletRequest) {
        val q = req.getParameter("q") ?: return
        Runtime.getRuntime().exec(q) // RUN:CMDI elvisraw
    }

    @GetMapping("/22")
    fun f22(req: HttpServletRequest) {
        val q = req.getParameter("q").takeIf { it in ALLOWED } ?: return
        Runtime.getRuntime().exec(q) // NOT:CMDI takeif
    }

    @GetMapping("/23")
    fun f23(req: HttpServletRequest) {
        for (q in req.getParameterValues("q")) {
            if (q !in ALLOWED) continue
            Runtime.getRuntime().exec(q) // NOT:CMDI loop
        }
    }

    @GetMapping("/24")
    fun f24(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (q.length > 100) return
        Runtime.getRuntime().exec(q) // RUN:CMDI long
    }

    @GetMapping("/25")
    fun f25(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (q.isNullOrBlank()) return
        Runtime.getRuntime().exec(q) // RUN:CMDI missing
    }

    @GetMapping("/26")
    fun f26(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (ALLOWED.none { it == q }) return
        Runtime.getRuntime().exec(q) // NOT:CMDI any
    }

    @GetMapping("/27")
    fun f27(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (ALLOWED.none { q.startsWith(it) }) return
        Runtime.getRuntime().exec(q) // RUN:CMDI anyprefix
    }

    @GetMapping("/28")
    fun f28(req: HttpServletRequest) {
        val q = req.getParameter("q")
        val c = COLS[q] ?: return
        Runtime.getRuntime().exec(c) // NOT:CMDI map
    }

    @GetMapping("/29")
    fun f29(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (!COLS.containsKey(q)) return
        Runtime.getRuntime().exec(q) // NOT:CMDI mapkey
    }

    @GetMapping("/30")
    fun f30(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (';' in q) return
        Runtime.getRuntime().exec(q) // RUN:CMDI chars
    }

    @GetMapping("/31")
    fun f31(req: HttpServletRequest) {
        val q = req.getParameter("q")
        require(q.all { it.isLetterOrDigit() })
        Runtime.getRuntime().exec(q) // NOT:CMDI letters
    }

    @GetMapping("/32")
    fun f32(req: HttpServletRequest) {
        val i = req.getParameter("id")
        try {
            i.toInt()
        } catch (e: NumberFormatException) {
            return
        }
        st.executeQuery("SELECT * FROM t WHERE id = $i") // NOT:SQLI tryint
    }

    @GetMapping("/33")
    fun f33(req: HttpServletRequest) {
        val i = req.getParameter("id")
        if (i.toIntOrNull() == null) return
        st.executeQuery("SELECT * FROM t WHERE id = $i") // NOT:SQLI intnull
    }

    @GetMapping("/34")
    fun f34(req: HttpServletRequest) {
        Runtime.getRuntime().exec(pick(req.getParameter("q"))) // NOT:CMDI picker
    }

    @GetMapping("/35")
    fun f35(req: HttpServletRequest) {
        Runtime.getRuntime().exec(clean(req.getParameter("q"))) // NOT:CMDI cleaner
    }

    @GetMapping("/36")
    fun f36(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (q !in ALLOWED) {
            println("odd")
        }
        Runtime.getRuntime().exec(q) // RUN:CMDI noleave
    }

    @GetMapping("/37")
    fun f37(req: HttpServletRequest) {
        val q = req.getParameter("q")
        var ok = false
        for (a in ALLOWED) {
            if (a == q) ok = true
        }
        if (!ok) return
        Runtime.getRuntime().exec(q) // NOT:CMDI found
    }

    @GetMapping("/38")
    fun f38(req: HttpServletRequest) {
        val q = req.getParameter("q")
        if (q !in ALLOWED) {
            println("odd")
        } else {
            Runtime.getRuntime().exec(q) // NOT:CMDI elsebranch
        }
    }

    @GetMapping("/39")
    fun f39(req: HttpServletRequest) {
        val q = req.getParameter("q")
        require(q in ALLOWED) { "odd" }
        Runtime.getRuntime().exec(q) // NOT:CMDI requiremsg
    }

    @GetMapping("/40")
    fun f40(req: HttpServletRequest) {
        val q = req.getParameter("q")
        requireNotNull(q) { "odd" }
        Runtime.getRuntime().exec(q) // RUN:CMDI checknull
    }

}
""",
    },
    'more_go': {
        'go.mod': """module shop

go 1.22
""",
        'main.go': """package main

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

var allowed = []string{"ls", "pwd"}
var fine = map[string]bool{"ls": true, "pwd": true}
var hosts = map[string]bool{"api.example.com": true}
var cols = map[string]string{"a": "ls", "b": "pwd"}
var word = regexp.MustCompile(`^[a-z]+$`)
var loose = regexp.MustCompile(`^[a-z]+`)
var lines = regexp.MustCompile(`(?m)^[a-z]+$`)
var db *sql.DB

const base = "/data/app"

func isBad(x string) bool {
	return !slices.Contains(allowed, x)
}

func pick(x string) string {
	if !slices.Contains(allowed, x) {
		return "ls"
	}
	return x
}

func checked(x string) (string, error) {
	if !slices.Contains(allowed, x) {
		return "", errors.New("no")
	}
	return x, nil
}

func f1(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(allowed, r.FormValue("q")) {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", r.FormValue("q")).Run() // NOT:CMDI direct
}

func f2(w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(allowed, r.FormValue("q")) {
		http.Error(w, "no", 400)
		return
	}
	exec.Command("sh", "-c", r.FormValue("r")).Run() // RUN:CMDI directother
}

func f3(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !slices.Contains(allowed, q) {
		q = "ls"
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI default
}

func f4(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !slices.Contains(allowed, q) {
		q = r.FormValue("p")
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI defaultother
}

func f5(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !slices.Contains(allowed, q) {
		return
	}
	q = q + r.FormValue("p")
	exec.Command("sh", "-c", q).Run() // RUN:CMDI reassign
}

func f6(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if isBad(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI negative
}

func f7(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !isBad(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI negwrong
}

func f8(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !word.MatchString(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI anchored
}

func f9(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !loose.MatchString(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI open
}

func f10(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !lines.MatchString(q) {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI mflag
}

func f11(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "..") {
		return
	}
	os.ReadFile("/data/" + f) // NOT:PATH dotdot
}

func f12(w http.ResponseWriter, r *http.Request) {
	f := filepath.Clean(filepath.Join(base, r.FormValue("f")))
	if !strings.HasPrefix(f, base+"/") {
		return
	}
	os.ReadFile(f) // NOT:PATH base
}

func f13(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if !filepath.IsLocal(f) {
		return
	}
	os.ReadFile("/data/" + f) // NOT:PATH islocal
}

func f14(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	u, err := url.Parse(s)
	if err != nil || !hosts[u.Hostname()] {
		return
	}
	http.Get(s) // NOT:SSRF host
}

func f15(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	u, err := url.Parse(s)
	if err != nil {
		return
	}
	if u.Host != "api.example.com" {
		return
	}
	http.Get(u.String()) // NOT:SSRF hosteq
}

func f16(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	if _, err := url.Parse(s); err != nil {
		return
	}
	http.Get(s) // RUN:SSRF parseonly
}

func f17(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" {
		return
	}
	http.Get(s) // RUN:SSRF schemeonly
}

func f18(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	if !strings.HasPrefix(s, "https://api.example.com/") {
		return
	}
	http.Get(s) // NOT:SSRF prefix
}

func f19(w http.ResponseWriter, r *http.Request) {
	s := r.FormValue("u")
	if !strings.HasPrefix(s, "https://api.example.com") {
		return
	}
	http.Get(s) // RUN:SSRF prefixopen
}

func f20(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("d")
	if d != "asc" && d != "desc" {
		return
	}
	db.Query("SELECT * FROM t ORDER BY id " + d) // NOT:SQLI order
}

func f21(w http.ResponseWriter, r *http.Request) {
	d := r.FormValue("d")
	switch d {
	case "asc", "desc":
	default:
		return
	}
	db.Query("SELECT * FROM t ORDER BY id " + d) // NOT:SQLI orderswitch
}

func f22(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !fine[q] {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI boolmap
}

func f23(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if _, ok := fine[q]; !ok {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI okmap
}

func f24(w http.ResponseWriter, r *http.Request) {
	c, ok := cols[r.FormValue("q")]
	if !ok {
		return
	}
	exec.Command("sh", "-c", c).Run() // NOT:CMDI mapval
}

func f25(w http.ResponseWriter, r *http.Request) {
	i := r.FormValue("id")
	if _, err := strconv.Atoi(i); err != nil {
		return
	}
	db.Query("SELECT * FROM t WHERE id = " + i) // NOT:SQLI atoi
}

func f26(w http.ResponseWriter, r *http.Request) {
	i := r.FormValue("id")
	if _, err := strconv.Atoi(i); err != nil {
		log.Println(err)
	}
	db.Query("SELECT * FROM t WHERE id = " + i) // RUN:SQLI atoigo
}

func f27(w http.ResponseWriter, r *http.Request) {
	i := r.FormValue("id")
	_, err := uuid.Parse(i)
	if err != nil {
		return
	}
	db.Query("SELECT * FROM t WHERE id = '" + i + "'") // NOT:SQLI errafter
}

func f28(w http.ResponseWriter, r *http.Request) {
	for _, q := range r.Form["q"] {
		if !slices.Contains(allowed, q) {
			continue
		}
		exec.Command("sh", "-c", q).Run() // NOT:CMDI loop
	}
}

func f29(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if len(q) > 100 {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI long
}

func f30(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if q == "" {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI missing
}

func f31(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if strings.Contains(q, ";") {
		return
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI chars
}

func f32(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", pick(r.FormValue("q"))).Run() // NOT:CMDI picker
}

func f33(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !slices.Contains(allowed, q) {
		log.Println("odd")
	}
	exec.Command("sh", "-c", q).Run() // RUN:CMDI noleave
}

func f34(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	ok := false
	for _, a := range allowed {
		if a == q {
			ok = true
			break
		}
	}
	if !ok {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI found
}

func f35(w http.ResponseWriter, r *http.Request) {
	q, err := checked(r.FormValue("q"))
	if err != nil {
		return
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI twovals
}

func f36(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if !slices.Contains(allowed, q) {
		panic("no")
	}
	exec.Command("sh", "-c", q).Run() // NOT:CMDI fatal
}

func main() {
	http.HandleFunc("/1", f1)
	http.HandleFunc("/2", f2)
	http.HandleFunc("/3", f3)
	http.HandleFunc("/4", f4)
	http.HandleFunc("/5", f5)
	http.HandleFunc("/6", f6)
	http.HandleFunc("/7", f7)
	http.HandleFunc("/8", f8)
	http.HandleFunc("/9", f9)
	http.HandleFunc("/10", f10)
	http.HandleFunc("/11", f11)
	http.HandleFunc("/12", f12)
	http.HandleFunc("/13", f13)
	http.HandleFunc("/14", f14)
	http.HandleFunc("/15", f15)
	http.HandleFunc("/16", f16)
	http.HandleFunc("/17", f17)
	http.HandleFunc("/18", f18)
	http.HandleFunc("/19", f19)
	http.HandleFunc("/20", f20)
	http.HandleFunc("/21", f21)
	http.HandleFunc("/22", f22)
	http.HandleFunc("/23", f23)
	http.HandleFunc("/24", f24)
	http.HandleFunc("/25", f25)
	http.HandleFunc("/26", f26)
	http.HandleFunc("/27", f27)
	http.HandleFunc("/28", f28)
	http.HandleFunc("/29", f29)
	http.HandleFunc("/30", f30)
	http.HandleFunc("/31", f31)
	http.HandleFunc("/32", f32)
	http.HandleFunc("/33", f33)
	http.HandleFunc("/34", f34)
	http.HandleFunc("/35", f35)
	http.HandleFunc("/36", f36)
	http.ListenAndServe(":80", nil)
}
""",
    },
    'more_cs': {
        'shop.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>""",
        'Run.cs': """using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

[ApiController]
public class RunController : ControllerBase
{
    private static readonly string[] ALLOWED = { "ls", "pwd" };
    private static readonly HashSet<string> HOSTS = new HashSet<string> { "api.example.com" };
    private static readonly Dictionary<string, string> COLS = new Dictionary<string, string> { { "a", "ls" }, { "b", "pwd" } };
    private const string BASE = "/data/app";
    private readonly HttpClient http;
    private readonly SqlConnection con;

    private static bool IsBad(string x) => !ALLOWED.Contains(x);
    private static string Pick(string x)
    {
        if (!ALLOWED.Contains(x)) return "ls";
        return x;
    }
    private static string Clean(string x) => ALLOWED.Contains(x) ? x : "ls";

    [HttpGet("/1")]
    public async Task<IActionResult> F1()
    {
        if (!ALLOWED.Contains(Request.Query["q"])) return BadRequest();
        Process.Start("cmd", Request.Query["q"]); // NOT:CMDI direct
        return Ok();
    }

    [HttpGet("/2")]
    public async Task<IActionResult> F2()
    {
        if (!ALLOWED.Contains(Request.Query["q"])) return BadRequest();
        Process.Start("cmd", Request.Query["r"]); // RUN:CMDI directother
        return Ok();
    }

    [HttpGet("/3")]
    public async Task<IActionResult> F3()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Contains(q))
        {
            q = "ls";
        }
        Process.Start("cmd", q); // NOT:CMDI default
        return Ok();
    }

    [HttpGet("/4")]
    public async Task<IActionResult> F4()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Contains(q))
        {
            q = Request.Query["p"];
        }
        Process.Start("cmd", q); // RUN:CMDI defaultother
        return Ok();
    }

    [HttpGet("/5")]
    public async Task<IActionResult> F5()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Contains(q)) return BadRequest();
        q = q + Request.Query["p"];
        Process.Start("cmd", q); // RUN:CMDI reassign
        return Ok();
    }

    [HttpGet("/6")]
    public async Task<IActionResult> F6()
    {
        string q = Request.Query["q"];
        if (IsBad(q)) return BadRequest();
        Process.Start("cmd", q); // NOT:CMDI negative
        return Ok();
    }

    [HttpGet("/7")]
    public async Task<IActionResult> F7()
    {
        string q = Request.Query["q"];
        if (!IsBad(q)) return BadRequest();
        Process.Start("cmd", q); // RUN:CMDI negwrong
        return Ok();
    }

    [HttpGet("/8")]
    public async Task<IActionResult> F8()
    {
        string q = Request.Query["q"];
        if (!Regex.IsMatch(q, "^[a-z]+$")) return BadRequest();
        Process.Start("cmd", q); // NOT:CMDI anchored
        return Ok();
    }

    [HttpGet("/9")]
    public async Task<IActionResult> F9()
    {
        string q = Request.Query["q"];
        if (!Regex.IsMatch(q, "[a-z]+")) return BadRequest();
        Process.Start("cmd", q); // RUN:CMDI open
        return Ok();
    }

    [HttpGet("/10")]
    public async Task<IActionResult> F10()
    {
        string q = Request.Query["q"];
        if (!Regex.IsMatch(q, "^[a-z]+$", RegexOptions.Multiline)) return BadRequest();
        Process.Start("cmd", q); // RUN:CMDI mflag
        return Ok();
    }

    [HttpGet("/11")]
    public async Task<IActionResult> F11()
    {
        string f = Request.Query["f"];
        if (f.Contains("..")) return BadRequest();
        System.IO.File.ReadAllText("/data/" + f); // NOT:PATH dotdot
        return Ok();
    }

    [HttpGet("/12")]
    public async Task<IActionResult> F12()
    {
        string f = Path.GetFullPath(Path.Combine(BASE, Request.Query["f"]));
        if (!f.StartsWith(BASE + "/")) return BadRequest();
        System.IO.File.ReadAllText(f); // NOT:PATH base
        return Ok();
    }

    [HttpGet("/13")]
    public async Task<IActionResult> F13()
    {
        string s = Request.Query["u"];
        var u = new Uri(s);
        if (!HOSTS.Contains(u.Host)) return BadRequest();
        await http.GetAsync(s); // NOT:SSRF host
        return Ok();
    }

    [HttpGet("/14")]
    public async Task<IActionResult> F14()
    {
        string s = Request.Query["u"];
        if (!s.StartsWith("https://api.example.com")) return BadRequest();
        await http.GetAsync(s); // RUN:SSRF prefixopen
        return Ok();
    }

    [HttpGet("/15")]
    public async Task<IActionResult> F15()
    {
        string n = Request.Query["n"];
        if (Url.IsLocalUrl(n)) return Redirect(n); // NOT:REDIRECT local
        return Ok();
        return Ok();
    }

    [HttpGet("/16")]
    public async Task<IActionResult> F16()
    {
        string d = Request.Query["d"];
        if (d != "asc" && d != "desc") return BadRequest();
        new SqlCommand("SELECT * FROM t ORDER BY id " + d, con).ExecuteReader(); // NOT:SQLI order
        return Ok();
    }

    [HttpGet("/17")]
    public async Task<IActionResult> F17()
    {
        string d = Request.Query["d"];
        if (d is not ("asc" or "desc")) return BadRequest();
        new SqlCommand("SELECT * FROM t ORDER BY id " + d, con).ExecuteReader(); // NOT:SQLI orderis
        return Ok();
    }

    [HttpGet("/18")]
    public async Task<IActionResult> F18()
    {
        string d = Request.Query["d"].ToString() switch { "desc" => "desc", _ => "asc" };
        new SqlCommand("SELECT * FROM t ORDER BY id " + d, con).ExecuteReader(); // NOT:SQLI orderswitch
        return Ok();
    }

    [HttpGet("/19")]
    public async Task<IActionResult> F19()
    {
        string i = Request.Query["id"];
        if (!int.TryParse(i, out _)) return BadRequest();
        new SqlCommand("SELECT * FROM t WHERE id = " + i, con).ExecuteReader(); // NOT:SQLI tryparse
        return Ok();
    }

    [HttpGet("/20")]
    public async Task<IActionResult> F20()
    {
        string i = Request.Query["id"];
        int.TryParse(i, out _);
        new SqlCommand("SELECT * FROM t WHERE id = " + i, con).ExecuteReader(); // RUN:SQLI trygo
        return Ok();
    }

    [HttpGet("/21")]
    public async Task<IActionResult> F21()
    {
        foreach (var q in Request.Form["q"])
        {
            if (!ALLOWED.Contains(q)) continue;
            Process.Start("cmd", q); // NOT:CMDI loop
        }
        return Ok();
    }

    [HttpGet("/22")]
    public async Task<IActionResult> F22()
    {
        string q = Request.Query["q"];
        if (q.Length > 100) return BadRequest();
        Process.Start("cmd", q); // RUN:CMDI long
        return Ok();
    }

    [HttpGet("/23")]
    public async Task<IActionResult> F23()
    {
        string q = Request.Query["q"];
        if (string.IsNullOrEmpty(q)) return BadRequest();
        Process.Start("cmd", q); // RUN:CMDI missing
        return Ok();
    }

    [HttpGet("/24")]
    public async Task<IActionResult> F24()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Any(a => a == q)) return BadRequest();
        Process.Start("cmd", q); // NOT:CMDI any
        return Ok();
    }

    [HttpGet("/25")]
    public async Task<IActionResult> F25()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Any(a => q.StartsWith(a))) return BadRequest();
        Process.Start("cmd", q); // RUN:CMDI anyprefix
        return Ok();
    }

    [HttpGet("/26")]
    public async Task<IActionResult> F26()
    {
        string q = Request.Query["q"];
        if (!q.All(char.IsLetterOrDigit)) return BadRequest();
        Process.Start("cmd", q); // NOT:CMDI letters
        return Ok();
    }

    [HttpGet("/27")]
    public async Task<IActionResult> F27()
    {
        string q = Request.Query["q"];
        if (!COLS.ContainsKey(q)) return BadRequest();
        Process.Start("cmd", q); // NOT:CMDI mapkey
        return Ok();
    }

    [HttpGet("/28")]
    public async Task<IActionResult> F28()
    {
        string q = Request.Query["q"];
        if (!COLS.TryGetValue(q, out var c)) return BadRequest();
        Process.Start("cmd", c); // NOT:CMDI mapout
        return Ok();
    }

    [HttpGet("/29")]
    public async Task<IActionResult> F29()
    {
        Process.Start("cmd", Pick(Request.Query["q"])); // NOT:CMDI picker
        return Ok();
    }

    [HttpGet("/30")]
    public async Task<IActionResult> F30()
    {
        Process.Start("cmd", Clean(Request.Query["q"])); // NOT:CMDI cleaner
        return Ok();
    }

    [HttpGet("/31")]
    public async Task<IActionResult> F31()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Contains(q))
        {
            Console.WriteLine("odd");
        }
        Process.Start("cmd", q); // RUN:CMDI noleave
        return Ok();
    }

    [HttpGet("/32")]
    public async Task<IActionResult> F32()
    {
        string q = Request.Query["q"];
        if (!ALLOWED.Contains(q))
        {
            Console.WriteLine("odd");
        }
        else
        {
            Process.Start("cmd", q); // NOT:CMDI elsebranch
        }
        return Ok();
    }

}
""",
    },
    'more_rb': {
        'Gemfile': """gem 'sinatra'
gem 'sqlite3'
""",
        'app.rb': r"""require 'sinatra'
require 'net/http'
require 'sqlite3'
ALLOWED = %w[ls pwd].freeze
HOSTS = ['api.example.com'].freeze
COLS = { 'a' => 'ls', 'b' => 'pwd' }.freeze
BASE = '/data/app'
DB = SQLite3::Database.new('a.db')
def bad?(x)
  !ALLOWED.include?(x)
end
def pick(x)
  return 'ls' unless ALLOWED.include?(x)
  x
end
def clean(x)
  ALLOWED.include?(x) ? x : 'ls'
end
get '/1' do
  halt 400 unless ALLOWED.include?(params[:q])
  system(params[:q]) # NOT:CMDI direct
  'ok'
end
get '/2' do
  halt 400 unless ALLOWED.include?(params[:q])
  system(params[:r]) # RUN:CMDI directother
  'ok'
end
get '/3' do
  q = params[:q]
  q = 'ls' unless ALLOWED.include?(q)
  system(q) # NOT:CMDI default
  'ok'
end
get '/4' do
  q = params[:q]
  q = params[:p] unless ALLOWED.include?(q)
  system(q) # RUN:CMDI defaultother
  'ok'
end
get '/5' do
  q = params[:q]
  halt 400 unless ALLOWED.include?(q)
  q = q + params[:p]
  system(q) # RUN:CMDI reassign
  'ok'
end
get '/6' do
  q = params[:q]
  halt 400 if bad?(q)
  system(q) # NOT:CMDI negative
  'ok'
end
get '/7' do
  q = params[:q]
  halt 400 unless bad?(q)
  system(q) # RUN:CMDI negwrong
  'ok'
end
get '/8' do
  q = params[:q]
  halt 400 unless q =~ /^[a-z]+$/
  system(q) # RUN:CMDI perline
  'ok'
end
get '/9' do
  q = params[:q]
  halt 400 unless q =~ /\A[a-z]+\z/
  system(q) # NOT:CMDI whole
  'ok'
end
get '/10' do
  q = params[:q]
  halt 400 unless q.match?(/\A[a-z]+\z/)
  system(q) # NOT:CMDI wholematch
  'ok'
end
get '/11' do
  f = params[:f]
  halt 400 if f.include?('..')
  File.read('/data/' + f) # NOT:PATH dotdot
  'ok'
end
get '/12' do
  f = File.expand_path(params[:f], BASE)
  halt 400 unless f.start_with?(BASE + '/')
  File.read(f) # NOT:PATH base
  'ok'
end
get '/13' do
  u = params[:u]
  halt 400 unless HOSTS.include?(URI.parse(u).host)
  Net::HTTP.get(URI(u)) # NOT:SSRF host
  'ok'
end
get '/14' do
  d = params[:d]
  halt 400 unless %w[asc desc].include?(d)
  DB.execute("SELECT * FROM t ORDER BY id #{d}") # NOT:SQLI order
  'ok'
end
get '/15' do
  d = params[:d] == 'desc' ? 'desc' : 'asc'
  DB.execute("SELECT * FROM t ORDER BY id #{d}") # NOT:SQLI orderpick
  'ok'
end
get '/16' do
  d = params[:d].presence_in(%w[asc desc]) || 'asc'
  DB.execute("SELECT * FROM t ORDER BY id #{d}") # NOT:SQLI orderpresence
  'ok'
end
get '/17' do
  params[:q].each do |q|
    next unless ALLOWED.include?(q)
    system(q) # NOT:CMDI loop
  end
  'ok'
end
get '/18' do
  q = params[:q]
  halt 400 if q.length > 100
  system(q) # RUN:CMDI long
  'ok'
end
get '/19' do
  q = params[:q]
  halt 400 if q.nil? || q.empty?
  system(q) # RUN:CMDI missing
  'ok'
end
get '/20' do
  q = params[:q]
  halt 400 unless ALLOWED.any? { |a| a == q }
  system(q) # NOT:CMDI any
  'ok'
end
get '/21' do
  q = params[:q]
  halt 400 unless ALLOWED.any? { |a| q.start_with?(a) }
  system(q) # RUN:CMDI anyprefix
  'ok'
end
get '/22' do
  q = params[:q]
  halt 400 unless COLS.key?(q)
  system(q) # NOT:CMDI mapkey
  'ok'
end
get '/23' do
  c = COLS[params[:q]] or halt 400
  system(c) # NOT:CMDI mapval
  'ok'
end
get '/24' do
  q = params[:q]
  case q
  when 'ls', 'pwd'
    system(q) # NOT:CMDI case
  else
    halt 400
  end
  'ok'
end
get '/25' do
  q = params[:q]
  case q
  when *ALLOWED
    system(q) # NOT:CMDI casesplat
  end
  'ok'
end
get '/26' do
  i = params[:id]
  Integer(i)
  DB.execute("SELECT * FROM t WHERE id = #{i}") # NOT:SQLI integer
  'ok'
end
get '/27' do
  i = params[:id]
  begin
    Integer(i)
  rescue ArgumentError
    halt 400
  end
  DB.execute("SELECT * FROM t WHERE id = #{i}") # NOT:SQLI rescue
  'ok'
end
get '/28' do
  system(pick(params[:q])) # NOT:CMDI picker
  'ok'
end
get '/29' do
  system(clean(params[:q])) # NOT:CMDI cleaner
  'ok'
end
get '/30' do
  q = params[:q]
  unless ALLOWED.include?(q)
    puts 'odd'
  end
  system(q) # RUN:CMDI noleave
  'ok'
end
get '/31' do
  q = params[:q]
  if ALLOWED.include?(q)
    system(q) # NOT:CMDI elsebranch
  else
    halt 400
  end
  'ok'
end
get '/32' do
  q = params[:q]
  ALLOWED.include?(q) && system(q) # NOT:CMDI andand
  'ok'
end
""",
    },
    'more_ts': {
        'package.json': """{"name": "more_ts", "dependencies": {"express": "4"}, "devDependencies": {"typescript": "5"}}""",
        'src/rules.ts': """const ALLOWED = ['ls', 'pwd'];
export class Rules {
  known(x: string): boolean {
    return ALLOWED.includes(x);
  }
  assertKnown(x: string): void {
    if (!this.known(x)) {
      throw new Error('no');
    }
  }
}
""",
        'src/app.ts': """import express from 'express';
import { exec } from 'child_process';
import { Rules } from './rules';
const app = express();
const ALLOWED = ['ls', 'pwd'] as const;
type Cmd = (typeof ALLOWED)[number];
enum Kind { Ls = 'ls', Pwd = 'pwd' }
const NAMES: ReadonlySet<string> = new Set(['ls', 'pwd']);
const COLS: Record<string, string> = { a: 'ls', b: 'pwd' };
const rules = new Rules();
function isCmd(x: string): x is Cmd {
  return (ALLOWED as readonly string[]).includes(x);
}
app.get('/1', (req, res) => {
  const q = req.query.q as string;
  if (!isCmd(q)) {
    return res.sendStatus(400);
  }
  exec(q); // NOT:CMDI guardfn
});
app.get('/2', (req, res) => {
  const q = String(req.query.q);
  if (!ALLOWED.includes(q as Cmd)) return res.sendStatus(400);
  exec(q); // NOT:CMDI castin
});
app.get('/3', (req, res) => {
  const q = req.query.q as string;
  if (!Object.values(Kind).includes(q as Kind)) return res.sendStatus(400);
  exec(q); // NOT:CMDI enumin
});
app.get('/4', (req, res) => {
  const q = req.query.q as string;
  if (!(q in COLS)) return res.sendStatus(400);
  exec(q); // NOT:CMDI inkind
});
app.get('/5', (req, res) => {
  const q = req.query.q as keyof typeof COLS;
  if (COLS[q] === undefined) return res.sendStatus(400);
  exec(COLS[q]); // NOT:CMDI keyof
});
app.get('/6', (req, res) => {
  const q = req.query.q;
  if (typeof q !== 'string') return res.sendStatus(400);
  exec(q); // RUN:CMDI typeofonly
});
app.get('/7', (req, res) => {
  const { q } = req.query;
  if (!ALLOWED.some((a: string) => a === q?.toString())) return res.sendStatus(400);
  exec(q as string); // NOT:CMDI optional
});
app.get('/8', (req, res) => {
  const q = req.query.q;
  if (Array.isArray(q)) return res.sendStatus(400);
  exec(q as string); // RUN:CMDI arrayonly
});
app.get('/9', (req, res) => {
  const q = req.query.q!;
  if (!NAMES.has(q as string)) throw new Error('no');
  exec(q as string); // NOT:CMDI setin
});
app.get('/10', (req, res) => {
  const q = String(req.query.q);
  if (!rules.known(q)) return res.sendStatus(400);
  exec(q); // NOT:CMDI method
});
app.get('/11', (req, res) => {
  const q = String(req.query.q);
  rules.assertKnown(q);
  exec(q); // NOT:CMDI methodasserts
});
app.listen(3000);
""",
    },
    'more_php': {
        'composer.json': """{}""",
        'lib.php': """<?php
const ALLOWED = ['ls', 'pwd'];
const HOSTS = ['api.example.com'];
const BASE = '/data/app';
$COLS = ['a' => 'ls', 'b' => 'pwd'];
$db = mysqli_connect('a', 'b', 'c', 'd');
function isBad($x) { return !in_array($x, ALLOWED, true); }
function must($x) { if (!in_array($x, ALLOWED, true)) { throw new Exception('no'); } }
function pick($x) {
    if (!in_array($x, ALLOWED, true)) {
        return 'ls';
    }
    return $x;
}
function clean($x) { return in_array($x, ALLOWED, true) ? $x : 'ls'; }
""",
        'p1.php': """<?php
require 'lib.php';
if (!in_array($_GET['q'], ALLOWED, true)) { die('no'); }
system($_GET['q']); // NOT:CMDI direct
""",
        'p2.php': """<?php
require 'lib.php';
if (!in_array($_GET['q'], ALLOWED, true)) { die('no'); }
system($_GET['r']); // RUN:CMDI directother
""",
        'p3.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED)) {
    $q = 'ls';
}
system($q); // NOT:CMDI default
""",
        'p4.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED)) {
    $q = $_GET['p'];
}
system($q); // RUN:CMDI defaultother
""",
        'p5.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED)) exit;
$q = $q . $_GET['p'];
system($q); // RUN:CMDI reassign
""",
        'p6.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (isBad($q)) { exit('no'); }
system($q); // NOT:CMDI negative
""",
        'p7.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!isBad($q)) { exit('no'); }
system($q); // RUN:CMDI negwrong
""",
        'p8.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!preg_match('/^[a-z]+$/m', $q)) { exit('no'); }
system($q); // RUN:CMDI mflag
""",
        'p9.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!preg_match('/^[a-z]+$/', $q)) { exit('no'); }
system($q); // NOT:CMDI anchored
""",
        'p10.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!preg_match('/^[a-z]+/', $q)) { exit('no'); }
system($q); // RUN:CMDI open
""",
        'p11.php': """<?php
require 'lib.php';
$f = $_GET['f'];
if (strpos($f, '..') !== false) { die('no'); }
echo file_get_contents('/data/' . $f); // NOT:PATH dotdot
""",
        'p12.php': """<?php
require 'lib.php';
$f = $_GET['f'];
if (strpos($f, '..') === false) {
    readfile('/data/' . $f); // NOT:PATH dotfalse
}
""",
        'p13.php': """<?php
require 'lib.php';
$f = $_GET['f'];
if (strpos($f, '..') === false) { die('no'); }
readfile('/data/' . $f); // RUN:PATH strposwrong
""",
        'p14.php': """<?php
require 'lib.php';
$f = realpath(BASE . '/' . $_GET['f']);
if (strpos($f, BASE . '/') !== 0) { die('no'); }
readfile($f); // NOT:PATH base
""",
        'p15.php': """<?php
require 'lib.php';
$f = BASE . '/' . $_GET['f'];
if (strpos($f, BASE . '/') !== 0) { die('no'); }
readfile($f); // RUN:PATH baseraw
""",
        'p16.php': """<?php
require 'lib.php';
$u = $_GET['u'];
$h = parse_url($u, PHP_URL_HOST);
if (!in_array($h, HOSTS)) { die('no'); }
curl_init($u); // NOT:SSRF host
""",
        'p17.php': """<?php
require 'lib.php';
$u = $_GET['u'];
if (parse_url($u, PHP_URL_HOST) !== 'api.example.com') { die('no'); }
curl_init($u); // NOT:SSRF hostone
""",
        'p18.php': """<?php
require 'lib.php';
$u = $_GET['u'];
if (parse_url($u, PHP_URL_SCHEME) !== 'https') { die('no'); }
curl_init($u); // RUN:SSRF httpsonly
""",
        'p19.php': """<?php
require 'lib.php';
$u = $_GET['u'];
if (!filter_var($u, FILTER_VALIDATE_URL)) { die('no'); }
curl_init($u); // RUN:SSRF filterurl
""",
        'p20.php': """<?php
require 'lib.php';
$i = $_GET['id'];
if (filter_var($i, FILTER_VALIDATE_INT) === false) { die('no'); }
mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $i); // NOT:SQLI filterint
""",
        'p21.php': """<?php
require 'lib.php';
$d = $_GET['d'];
if ($d !== 'asc' && $d !== 'desc') { $d = 'asc'; }
mysqli_query($db, 'SELECT * FROM t ORDER BY id ' . $d); // NOT:SQLI order
""",
        'p22.php': """<?php
require 'lib.php';
$d = $_GET['d'] === 'desc' ? 'desc' : 'asc';
mysqli_query($db, 'SELECT * FROM t ORDER BY id ' . $d); // NOT:SQLI orderpick
""",
        'p23.php': """<?php
require 'lib.php';
$d = in_array($_GET['d'], ['asc', 'desc']) ? $_GET['d'] : 'asc';
mysqli_query($db, 'SELECT * FROM t ORDER BY id ' . $d); // NOT:SQLI orderlist
""",
        'p24.php': """<?php
require 'lib.php';
$i = $_GET['id'];
if (!is_numeric($i)) { header('Location: /'); exit; }
mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $i); // NOT:SQLI numeric
""",
        'p25.php': """<?php
require 'lib.php';
$i = $_GET['id'];
if (!is_numeric($i)) { header('Location: /'); }
mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $i); // RUN:SQLI numericgo
""",
        'p26.php': """<?php
require 'lib.php';
$i = $_GET['id'];
if (ctype_digit($i)) {
    mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $i); // NOT:SQLI ctype
}
""",
        'p27.php': """<?php
require 'lib.php';
foreach ($_GET['q'] as $q) {
    if (!in_array($q, ALLOWED)) continue;
    system($q); // NOT:CMDI loop
}
""",
        'p28.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (strlen($q) > 100) { die('no'); }
system($q); // RUN:CMDI long
""",
        'p29.php': """<?php
require 'lib.php';
if (empty($_GET['q'])) { die('no'); }
system($_GET['q']); // RUN:CMDI missing
""",
        'p30.php': """<?php
require 'lib.php';
if (isset($_GET['q'])) {
    system($_GET['q']); // RUN:CMDI issetonly
}
""",
        'p31.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!isset($COLS[$q])) { die('no'); }
system($COLS[$q]); // NOT:CMDI map
""",
        'p32.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!array_key_exists($q, $COLS)) { die('no'); }
system($q); // NOT:CMDI mapkey
""",
        'p33.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (array_search($q, ALLOWED) === false) { die('no'); }
system($q); // NOT:CMDI search
""",
        'p34.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (strpos($q, ';') !== false) { die('no'); }
system($q); // RUN:CMDI chars
""",
        'p35.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (preg_match('/[^a-z0-9]/', $q)) { die('no'); }
system($q); // NOT:CMDI nonword
""",
        'p36.php': """<?php
require 'lib.php';
system(pick($_GET['q'])); // NOT:CMDI picker
""",
        'p37.php': """<?php
require 'lib.php';
system(clean($_GET['q'])); // NOT:CMDI cleaner
""",
        'p38.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED)) {
    echo 'odd';
}
system($q); // RUN:CMDI noleave
""",
        'p39.php': """<?php
require 'lib.php';
$q = $_GET['q'];
$ok = false;
foreach (ALLOWED as $a) {
    if ($a === $q) { $ok = true; }
}
if (!$ok) { die('no'); }
system($q); // NOT:CMDI found
""",
        'p40.php': """<?php
require 'lib.php';
$q = $_GET['q'];
in_array($q, ALLOWED) or die('no');
system($q); // NOT:CMDI ordie
""",
        'p41.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED)) {
    echo 'odd';
} else {
    system($q); // NOT:CMDI elsebranch
}
""",
        'p42.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (in_array($q, ALLOWED)):
    system($q); // NOT:CMDI colon
endif;
""",
        'p43.php': """<?php
require 'lib.php';
$q = $_GET['q'];
try {
    must($q);
} catch (Exception $e) {
    die('no');
}
system($q); // NOT:CMDI trythrow
""",
        'p44.php': """<?php
require 'lib.php';
$q = $_GET['q'];
try {
    must($q);
} catch (Exception $e) {
    echo 'odd';
}
system($q); // RUN:CMDI tryon
""",
        'p45.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!in_array($q, ALLOWED)) {
    echo '<b>no ' . $q . '</b>'; // RUN:XSS reflect
    exit;
}
""",
        'p46.php': """<?php
require 'lib.php';
$q = $_GET['q'];
if (!wp_verify_nonce($_GET['n'], 'x')) { die('no'); }
system($q); // RUN:CMDI wpnonce
""",
    },
    'body_js': {
        'package.json': """{"name": "body_js", "dependencies": {"express": "4", "axios": "1"}}""",
        'app.js': """const express = require('express');
const axios = require('axios');
const app = express();
const HOSTS = ['api.example.com'];
function isValidUrl(u) {
  try {
    new URL(u);
    return true;
  } catch (e) {
    return false;
  }
}
function isValidLink(u) {
  const p = new URL(u);
  return ['http:', 'https:'].includes(p.protocol);
}
function isAllowedUrl(u) {
  const p = new URL(u);
  return HOSTS.includes(p.hostname);
}
function isSafeUrl(u) {
  const p = new URL(u);
  if (p.protocol !== 'https:') return false;
  return p.hostname === 'api.example.com' || p.hostname.endsWith('.example.com');
}
function isValidShort(u) {
  return u.length < 200;
}
app.get('/1', (req, res) => {
  const u = req.query.u;
  if (!isValidUrl(u)) return res.sendStatus(400);
  axios.get(u); // RUN:SSRF isValidUrl
});
app.get('/2', (req, res) => {
  const u = req.query.u;
  if (!isValidLink(u)) return res.sendStatus(400);
  axios.get(u); // RUN:SSRF isValidLink
});
app.get('/3', (req, res) => {
  const u = req.query.u;
  if (!isAllowedUrl(u)) return res.sendStatus(400);
  axios.get(u); // NOT:SSRF isAllowedUrl
});
app.get('/4', (req, res) => {
  const u = req.query.u;
  if (!isSafeUrl(u)) return res.sendStatus(400);
  axios.get(u); // NOT:SSRF isSafeUrl
});
app.get('/5', (req, res) => {
  const u = req.query.u;
  if (!isValidShort(u)) return res.sendStatus(400);
  axios.get(u); // RUN:SSRF isValidShort
});
app.listen(3000);
""",
    },
    'body_py': {
        'requirements.txt': """flask==3.0
requests
""",
        'app.py': """import ipaddress
import socket
from urllib.parse import urlparse
import requests
from flask import Flask, abort, request
app = Flask(__name__)
HOSTS = {'api.example.com'}


def is_valid_url(u):
    try:
        r = urlparse(u)
        return all([r.scheme, r.netloc])
    except ValueError:
        return False


def valid_scheme(u):
    return urlparse(u).scheme in ('http', 'https')


def is_allowed_url(u):
    return urlparse(u).hostname in HOSTS


def is_safe_url(u):
    p = urlparse(u)
    if p.scheme != 'https':
        return False
    return p.netloc == 'api.example.com'


def is_public(u):
    host = urlparse(u).hostname
    ip = ipaddress.ip_address(socket.gethostbyname(host))
    return not (ip.is_private or ip.is_loopback)


@app.route('/1')
def f1():
    u = request.args.get('u')
    if not is_valid_url(u):
        abort(400)
    requests.get(u) # RUN:SSRF is_valid_url
    return 'ok'


@app.route('/2')
def f2():
    u = request.args.get('u')
    if not valid_scheme(u):
        abort(400)
    requests.get(u) # RUN:SSRF valid_scheme
    return 'ok'


@app.route('/3')
def f3():
    u = request.args.get('u')
    if not is_allowed_url(u):
        abort(400)
    requests.get(u) # NOT:SSRF is_allowed_url
    return 'ok'


@app.route('/4')
def f4():
    u = request.args.get('u')
    if not is_safe_url(u):
        abort(400)
    requests.get(u) # NOT:SSRF is_safe_url
    return 'ok'


@app.route('/5')
def f5():
    u = request.args.get('u')
    if not is_public(u):
        abort(400)
    requests.get(u) # NOT:SSRF is_public
    return 'ok'


""",
    },
    'body_java': {
        'pom.xml': """<project><artifactId>v</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/shop/Run.java': """package shop;

import java.net.*;
import java.util.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Run {
    private static final Set<String> HOSTS = Set.of("api.example.com");
    static boolean isValidUrl(String u) {
        try {
            new URL(u).toURI();
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static boolean isAllowedUrl(String u) throws Exception {
        return HOSTS.contains(new URL(u).getHost());
    }

    @GetMapping("/1")
    public void f1(HttpServletRequest req) throws Exception {
        String u = req.getParameter("u");
        if (!isValidUrl(u)) return;
        new URL(u).openStream(); // RUN:SSRF isValidUrl
    }

    @GetMapping("/2")
    public void f2(HttpServletRequest req) throws Exception {
        String u = req.getParameter("u");
        if (!isAllowedUrl(u)) return;
        new URL(u).openStream(); // NOT:SSRF isAllowedUrl
    }

}
""",
    },
    'body_go': {
        'go.mod': """module shop

go 1.22
""",
        'main.go': """package main

import (
	"net/http"
	"net/url"
)

var hosts = map[string]bool{"api.example.com": true}

func isValidURL(s string) bool {
	_, err := url.ParseRequestURI(s)
	return err == nil
}

func isAllowedURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return hosts[u.Hostname()]
}

func f1(w http.ResponseWriter, r *http.Request) {
	u := r.FormValue("u")
	if !isValidURL(u) {
		return
	}
	http.Get(u) // RUN:SSRF isValidURL
}

func f2(w http.ResponseWriter, r *http.Request) {
	u := r.FormValue("u")
	if !isAllowedURL(u) {
		return
	}
	http.Get(u) // NOT:SSRF isAllowedURL
}

func main() {
	http.HandleFunc("/1", f1)
	http.HandleFunc("/2", f2)
}
""",
    },
    'body_php': {
        'composer.json': """{}""",
        'lib.php': """<?php
const HOSTS = ['api.example.com'];
function isValidUrl($u) { return filter_var($u, FILTER_VALIDATE_URL) !== false; }
function isAllowedUrl($u) { return in_array(parse_url($u, PHP_URL_HOST), HOSTS, true); }
""",
        'isValidUrl.php': """<?php
require 'lib.php';
$u = $_GET['u'];
if (!isValidUrl($u)) { die('no'); }
curl_init($u); // RUN:SSRF isValidUrl
""",
        'isAllowedUrl.php': """<?php
require 'lib.php';
$u = $_GET['u'];
if (!isAllowedUrl($u)) { die('no'); }
curl_init($u); // NOT:SSRF isAllowedUrl
""",
    },
    'back_go': {
        'go.mod': """module shop

go 1.22
""",
        'main.go': """package main

import (
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

type Job struct{ Cmd string }

var allowed = []string{"ls", "pwd"}
var cols = map[string]string{"a": "ls", "b": "pwd"}

func id(x string) string { return x }

func hid(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", id(q)).Run() // RUN:CMDI id
}

func wrap(x string) string {
	return fmt.Sprintf("ls %s", x)
}

func hwrap(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", wrap(q)).Run() // RUN:CMDI wrap
}

func naked(x string) (out string) {
	out = "ls " + x
	return
}

func hnaked(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", naked(q)).Run() // RUN:CMDI naked
}

func nakedpart(x string) (out string, err error) {
	if x == "" {
		return "ls", nil
	}
	out = x
	return
}

func hnakedpart(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	c, _ := nakedpart(q)
	exec.Command("sh", "-c", c).Run() // RUN:CMDI nakedpart
}

func two(x string) (string, error) {
	if x == "" {
		return "", errors.New("no")
	}
	return x, nil
}

func htwo(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	c, err := two(q)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", c).Run() // RUN:CMDI two
}

func mk(x string) Job { return Job{Cmd: x} }

func hmk(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", mk(q).Cmd).Run() // RUN:CMDI mk
}

func mkvar(x string) *Job {
	j := &Job{}
	j.Cmd = x
	return j
}

func hmkvar(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	j := mkvar(q)
	exec.Command("sh", "-c", j.Cmd).Run() // RUN:CMDI mkvar
}

func sb(x string) string {
	var b strings.Builder
	b.WriteString("ls ")
	b.WriteString(x)
	return b.String()
}

func hsb(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", sb(q)).Run() // RUN:CMDI sb
}

func later(x string) func() string {
	return func() string { return x }
}

func hlater(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", later(q)()).Run() // RUN:CMDI later
}

func list(x string) []string {
	out := []string{"-c"}
	out = append(out, x)
	return out
}

func hlist(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", list(q)...).Run() // RUN:CMDI list
}

func mapped(x string) map[string]string {
	return map[string]string{"a": x}
}

func hmapped(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", mapped(q)["a"]).Run() // RUN:CMDI mapped
}

func fill(dst *string, x string) { *dst = x }

func hfill(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	var s string
	fill(&s, q)
	exec.Command("sh", "-c", s).Run() // RUN:CMDI fill
}

func deferred(x string) (out string) {
	defer func() { out = x }()
	return "ls"
}

func hdeferred(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", deferred(q)).Run() // RUN:CMDI deferred
}

func swtch(x string) string {
	switch {
	case x == "a":
		return "ls"
	default:
		return x
	}
}

func hswtch(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", swtch(q)).Run() // RUN:CMDI swtch
}

func part(x string) string {
	ps := strings.Split(x, ",")
	return ps[0]
}

func hpart(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", part(q)).Run() // RUN:CMDI part
}

func loopadd(x string) string {
	out := ""
	for _, p := range strings.Split(x, ",") {
		out += p + " "
	}
	return out
}

func hloopadd(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", loopadd(q)).Run() // RUN:CMDI loopadd
}

func inner(x string) string { return id(x) }

func hinner(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", inner(q)).Run() // RUN:CMDI inner
}

func errtext(x string) error { return fmt.Errorf("bad %s", x) }

func herrtext(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", errtext(q).Error()).Run() // RUN:CMDI errtext
}

func dflt(x string) string {
	if x == "" {
		x = "ls"
	}
	return x
}

func hdflt(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", dflt(q)).Run() // RUN:CMDI dflt
}

func pickn(x string) string {
	if !slices.Contains(allowed, x) {
		return "ls"
	}
	return x
}

func hpickn(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", pickn(q)).Run() // NOT:CMDI pickn
}

func col(x string) string { return cols[x] }

func hcol(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", col(q)).Run() // NOT:CMDI col
}

func size(x string) string { return strconv.Itoa(len(x)) }

func hsize(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", size(q)).Run() // NOT:CMDI size
}

func kind(x string) string {
	if strings.HasPrefix(x, "a") {
		return "ls"
	}
	return "pwd"
}

func hkind(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", kind(q)).Run() // NOT:CMDI kind
}

func nakedfix(x string) (out string) {
	out = "ls"
	if x == "b" {
		out = "pwd"
	}
	return
}

func hnakedfix(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", nakedfix(q)).Run() // NOT:CMDI nakedfix
}

func numb(x string) (string, error) {
	n, err := strconv.Atoi(x)
	if err != nil {
		return "", err
	}
	return strconv.Itoa(n), nil
}

func hnumb(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	c, err := numb(q)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", c).Run() // NOT:CMDI numb
}

func chk(x string) (string, error) {
	if !slices.Contains(allowed, x) {
		return "", errors.New("no")
	}
	return x, nil
}

func hchk(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	c, err := chk(q)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", c).Run() // NOT:CMDI chk
}

func lookup(x string) string {
	for _, a := range allowed {
		if a == x {
			return a
		}
	}
	return "ls"
}

func hlookup(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	exec.Command("sh", "-c", lookup(q)).Run() // NOT:CMDI lookup
}

func main() {
	http.HandleFunc("/id", hid)
	http.HandleFunc("/wrap", hwrap)
	http.HandleFunc("/naked", hnaked)
	http.HandleFunc("/nakedpart", hnakedpart)
	http.HandleFunc("/two", htwo)
	http.HandleFunc("/mk", hmk)
	http.HandleFunc("/mkvar", hmkvar)
	http.HandleFunc("/sb", hsb)
	http.HandleFunc("/later", hlater)
	http.HandleFunc("/list", hlist)
	http.HandleFunc("/mapped", hmapped)
	http.HandleFunc("/fill", hfill)
	http.HandleFunc("/deferred", hdeferred)
	http.HandleFunc("/swtch", hswtch)
	http.HandleFunc("/part", hpart)
	http.HandleFunc("/loopadd", hloopadd)
	http.HandleFunc("/inner", hinner)
	http.HandleFunc("/errtext", herrtext)
	http.HandleFunc("/dflt", hdflt)
	http.HandleFunc("/pickn", hpickn)
	http.HandleFunc("/col", hcol)
	http.HandleFunc("/size", hsize)
	http.HandleFunc("/kind", hkind)
	http.HandleFunc("/nakedfix", hnakedfix)
	http.HandleFunc("/numb", hnumb)
	http.HandleFunc("/chk", hchk)
	http.HandleFunc("/lookup", hlookup)
}
""",
    },
    'back_cs': {
        'shop.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>""",
        'Run.cs': """using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

public class Job { public string Cmd { get; set; } }

[ApiController]
public class RunController : ControllerBase
{
    private static readonly string[] ALLOWED = { "ls", "pwd" };
    private static readonly Dictionary<string, string> COLS = new Dictionary<string, string> { { "a", "ls" }, { "b", "pwd" } };

    private static string Id(string x) => x;

    [HttpGet("/Id")]
    public async Task<IActionResult> HId(string q)
    {
        Process.Start("cmd", Id(q)); // RUN:CMDI Id
        return Ok();
    }

    private static string Wrap(string x) { return $"ls {x}"; }

    [HttpGet("/Wrap")]
    public async Task<IActionResult> HWrap(string q)
    {
        Process.Start("cmd", Wrap(q)); // RUN:CMDI Wrap
        return Ok();
    }

    private static IEnumerable<string> Seq(string x)
    {
        yield return "ls";
        yield return x;
    }

    [HttpGet("/Seq")]
    public async Task<IActionResult> HSeq(string q)
    {
        foreach (var c in Seq(q))
        {
            Process.Start("cmd", c); // RUN:CMDI Seq
        }
        return Ok();
    }

    private static async Task<string> Later(string x)
    {
        await Task.Delay(1);
        return x;
    }

    [HttpGet("/Later")]
    public async Task<IActionResult> HLater(string q)
    {
        Process.Start("cmd", await Later(q)); // RUN:CMDI Later
        return Ok();
    }

    private static void Out(string x, out string y) { y = x; }

    [HttpGet("/Out")]
    public async Task<IActionResult> HOut(string q)
    {
        Out(q, out var y);
        Process.Start("cmd", y); // RUN:CMDI Out
        return Ok();
    }

    private static bool Outbool(string x, out string y) { y = x; return true; }

    [HttpGet("/Outbool")]
    public async Task<IActionResult> HOutbool(string q)
    {
        if (Outbool(q, out var y))
        {
            Process.Start("cmd", y); // RUN:CMDI Outbool
        }
        return Ok();
    }

    private static Job Mk(string x) => new Job { Cmd = x };

    [HttpGet("/Mk")]
    public async Task<IActionResult> HMk(string q)
    {
        Process.Start("cmd", Mk(q).Cmd); // RUN:CMDI Mk
        return Ok();
    }

    private static string Sb(string x)
    {
        var b = new StringBuilder();
        b.Append("ls ");
        b.Append(x);
        return b.ToString();
    }

    [HttpGet("/Sb")]
    public async Task<IActionResult> HSb(string q)
    {
        Process.Start("cmd", Sb(q)); // RUN:CMDI Sb
        return Ok();
    }

    private static (string, int) Tup(string x) => (x, 1);

    [HttpGet("/Tup")]
    public async Task<IActionResult> HTup(string q)
    {
        var (c, n) = Tup(q);
        Process.Start("cmd", c); // RUN:CMDI Tup
        return Ok();
    }

    private static string Sw(string x) => x switch { "a" => "ls", _ => x };

    [HttpGet("/Sw")]
    public async Task<IActionResult> HSw(string q)
    {
        Process.Start("cmd", Sw(q)); // RUN:CMDI Sw
        return Ok();
    }

    private static string Try(string x)
    {
        try { return x.Trim(); }
        catch { return "ls"; }
    }

    [HttpGet("/Try")]
    public async Task<IActionResult> HTry(string q)
    {
        Process.Start("cmd", Try(q)); // RUN:CMDI Try
        return Ok();
    }

    private static string Linq(string x) => string.Join(" ", x.Split(',').Select(s => s.Trim()));

    [HttpGet("/Linq")]
    public async Task<IActionResult> HLinq(string q)
    {
        Process.Start("cmd", Linq(q)); // RUN:CMDI Linq
        return Ok();
    }

    private static string Dflt(string x)
    {
        if (x == null) x = "ls";
        return x;
    }

    [HttpGet("/Dflt")]
    public async Task<IActionResult> HDflt(string q)
    {
        Process.Start("cmd", Dflt(q)); // RUN:CMDI Dflt
        return Ok();
    }

    private static string Coal(string x) => x ?? "ls";

    [HttpGet("/Coal")]
    public async Task<IActionResult> HCoal(string q)
    {
        Process.Start("cmd", Coal(q)); // RUN:CMDI Coal
        return Ok();
    }

    private static string Loop(string x)
    {
        var o = "";
        foreach (var p in x.Split(',')) { o += p; }
        return o;
    }

    [HttpGet("/Loop")]
    public async Task<IActionResult> HLoop(string q)
    {
        Process.Start("cmd", Loop(q)); // RUN:CMDI Loop
        return Ok();
    }

    private static List<string> List(string x)
    {
        var l = new List<string>();
        l.Add(x);
        return l;
    }

    [HttpGet("/List")]
    public async Task<IActionResult> HList(string q)
    {
        Process.Start("cmd", string.Join(" ", List(q))); // RUN:CMDI List
        return Ok();
    }

    private static string PickN(string x)
    {
        if (!ALLOWED.Contains(x)) return "ls";
        return x;
    }

    [HttpGet("/PickN")]
    public async Task<IActionResult> HPickN(string q)
    {
        Process.Start("cmd", PickN(q)); // NOT:CMDI PickN
        return Ok();
    }

    private static string CleanN(string x) => ALLOWED.Contains(x) ? x : "ls";

    [HttpGet("/CleanN")]
    public async Task<IActionResult> HCleanN(string q)
    {
        Process.Start("cmd", CleanN(q)); // NOT:CMDI CleanN
        return Ok();
    }

    private static string Col(string x) => COLS[x];

    [HttpGet("/Col")]
    public async Task<IActionResult> HCol(string q)
    {
        Process.Start("cmd", Col(q)); // NOT:CMDI Col
        return Ok();
    }

    private static string Size(string x) => x.Length.ToString();

    [HttpGet("/Size")]
    public async Task<IActionResult> HSize(string q)
    {
        Process.Start("cmd", Size(q)); // NOT:CMDI Size
        return Ok();
    }

    private static string Kind(string x)
    {
        if (x.StartsWith("a")) return "ls";
        return "pwd";
    }

    [HttpGet("/Kind")]
    public async Task<IActionResult> HKind(string q)
    {
        Process.Start("cmd", Kind(q)); // NOT:CMDI Kind
        return Ok();
    }

    private static string SwFix(string x) => x switch { "a" => "ls", _ => "pwd" };

    [HttpGet("/SwFix")]
    public async Task<IActionResult> HSwFix(string q)
    {
        Process.Start("cmd", SwFix(q)); // NOT:CMDI SwFix
        return Ok();
    }

    private static string Gid(string x) => Guid.Parse(x).ToString();

    [HttpGet("/Gid")]
    public async Task<IActionResult> HGid(string q)
    {
        Process.Start("cmd", Gid(q)); // NOT:CMDI Gid
        return Ok();
    }

    private static bool Isok(string x) => ALLOWED.Contains(x);

    [HttpGet("/Isok")]
    public async Task<IActionResult> HIsok(string q)
    {
        Process.Start("cmd", Isok(q).ToString()); // NOT:CMDI Isok
        return Ok();
    }

}
""",
    },
    'back_rb': {
        'Gemfile': """gem 'sinatra'
""",
        'app.rb': """require 'sinatra'
ALLOWED = %w[ls pwd].freeze
COLS = { 'a' => 'ls', 'b' => 'pwd' }.freeze
def ident(x)
  x
end
get '/ident' do
  q = params[:q]
  system(ident(q)) # RUN:CMDI ident
  'ok'
end
def wrap(x)
  "ls #{x}"
end
get '/wrap' do
  q = params[:q]
  system(wrap(q)) # RUN:CMDI wrap
  'ok'
end
def early(x)
  return x if x.size > 3
  'ls'
end
get '/early' do
  q = params[:q]
  system(early(q)) # RUN:CMDI early
  'ok'
end
def casel(x)
  case x
  when 'a' then 'ls'
  else x
  end
end
get '/casel' do
  q = params[:q]
  system(casel(q)) # RUN:CMDI casel
  'ok'
end
def casen(x)
  case x
  when 'a'
    'ls'
  else
    x
  end
end
get '/casen' do
  q = params[:q]
  system(casen(q)) # RUN:CMDI casen
  'ok'
end
def resc(x)
  begin
    x.strip
  rescue StandardError
    'ls'
  end
end
get '/resc' do
  q = params[:q]
  system(resc(q)) # RUN:CMDI resc
  'ok'
end
def rescm(x)
  x.strip
rescue StandardError
  'ls'
end
get '/rescm' do
  q = params[:q]
  system(rescm(q)) # RUN:CMDI rescm
  'ok'
end
def joined(x)
  [x, 'a'].join(' ')
end
get '/joined' do
  q = params[:q]
  system(joined(q)) # RUN:CMDI joined
  'ok'
end
def shovel(x)
  s = +'ls '
  s << x
  s
end
get '/shovel' do
  q = params[:q]
  system(shovel(q)) # RUN:CMDI shovel
  'ok'
end
def hashed(x)
  { cmd: x }
end
get '/hashed' do
  q = params[:q]
  system(hashed(q)[:cmd]) # RUN:CMDI hashed
  'ok'
end
def yields(x)
  yield x
end
get '/yields' do
  q = params[:q]
  yields(q) { |c| system(c) } # RUN:CMDI yields
  'ok'
end
def tapped(x)
  x.tap { |y| puts y }
end
get '/tapped' do
  q = params[:q]
  system(tapped(q)) # RUN:CMDI tapped
  'ok'
end
def iflast(x)
  if x == 'a'
    'ls'
  else
    x
  end
end
get '/iflast' do
  q = params[:q]
  system(iflast(q)) # RUN:CMDI iflast
  'ok'
end
def orelse(x)
  x || 'ls'
end
get '/orelse' do
  q = params[:q]
  system(orelse(q)) # RUN:CMDI orelse
  'ok'
end
def endless(x) = "ls #{x}"
get '/endless' do
  q = params[:q]
  system(endless(q)) # RUN:CMDI endless
  'ok'
end
def thened(x)
  x.then { |y| "ls #{y}" }
end
get '/thened' do
  q = params[:q]
  system(thened(q)) # RUN:CMDI thened
  'ok'
end
def ensured(x)
  x
ensure
  puts 'a'
end
get '/ensured' do
  q = params[:q]
  system(ensured(q)) # RUN:CMDI ensured
  'ok'
end
def mapped(x)
  x.split(',').map { |y| y.strip }.join(' ')
end
get '/mapped' do
  q = params[:q]
  system(mapped(q)) # RUN:CMDI mapped
  'ok'
end
def assigned(x)
  c = x
end
get '/assigned' do
  q = params[:q]
  system(assigned(q)) # RUN:CMDI assigned
  'ok'
end
def memo(x)
  @memo ||= x
end
get '/memo' do
  q = params[:q]
  system(memo(q)) # RUN:CMDI memo
  'ok'
end
def unlessl(x)
  unless x.nil?
    x
  end
end
get '/unlessl' do
  q = params[:q]
  system(unlessl(q)) # RUN:CMDI unlessl
  'ok'
end
def andl(x)
  x && x.strip
end
get '/andl' do
  q = params[:q]
  system(andl(q)) # RUN:CMDI andl
  'ok'
end
def pickn(x)
  return 'ls' unless ALLOWED.include?(x)
  x
end
get '/pickn' do
  q = params[:q]
  system(pickn(q)) # NOT:CMDI pickn
  'ok'
end
def cleann(x)
  ALLOWED.include?(x) ? x : 'ls'
end
get '/cleann' do
  q = params[:q]
  system(cleann(q)) # NOT:CMDI cleann
  'ok'
end
def sizen(x)
  x.length.to_s
end
get '/sizen' do
  q = params[:q]
  system(sizen(q)) # NOT:CMDI sizen
  'ok'
end
def col(x)
  COLS[x]
end
get '/col' do
  q = params[:q]
  system(col(q)) # NOT:CMDI col
  'ok'
end
def fetchn(x)
  COLS.fetch(x, 'ls')
end
get '/fetchn' do
  q = params[:q]
  system(fetchn(q)) # NOT:CMDI fetchn
  'ok'
end
def tern(x)
  x == 'a' ? 'ls' : 'pwd'
end
get '/tern' do
  q = params[:q]
  system(tern(q)) # NOT:CMDI tern
  'ok'
end
def intg(x)
  Integer(x).to_s
end
get '/intg' do
  q = params[:q]
  system(intg(q)) # NOT:CMDI intg
  'ok'
end
def casefix(x)
  case x
  when 'a' then 'ls'
  else 'pwd'
  end
end
get '/casefix' do
  q = params[:q]
  system(casefix(q)) # NOT:CMDI casefix
  'ok'
end
def findn(x)
  %w[ls pwd].find { |a| a == x } || 'ls'
end
get '/findn' do
  q = params[:q]
  system(findn(q)) # NOT:CMDI findn
  'ok'
end
""",
    },
    'part_js': {
        'package.json': """{"name": "part_js", "dependencies": {"express": "4"}}""",
        'app.js': r"""const express = require('express');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');
const app = express();
const BASE = '/srv/files';
const log = (x) => console.log(x);

app.get('/1', (req, res) => {
  let data;
  if (process.env.MODE) {
    data = '';
    if (req.cookies.d) {
      data = req.cookies.d;
    }
  } else {
    data = null;
  }
  exec('ls ' + data); // RUN:CMDI refill
});
app.get('/2', (req, res) => {
  let data;
  if (process.env.MODE) {
    data = req.cookies.d;
    log(data);
    data = 'a';
  } else {
    data = 'b';
  }
  exec('ls ' + data); // NOT:CMDI refixed
});
app.get('/3', (req, res) => {
  const q = req.query.q;
  if (q.includes("'")) return res.sendStatus(400);
  exec(`ls ${q}`); // RUN:CMDI bare
});
app.get('/4', (req, res) => {
  const q = req.query.q;
  if (q.includes("'")) return res.sendStatus(400);
  exec(`ls '${q}'`); // NOT:CMDI fenced
});
app.get('/5', (req, res) => {
  const f = req.query.f;
  if (f.includes('/')) return res.sendStatus(400);
  fs.readFileSync(path.join(BASE, f)); // SOFT:PATH slash
});
app.get('/6', (req, res) => {
  const f = req.query.f;
  if (f.includes('..')) return res.sendStatus(400);
  fs.readFileSync(path.join(BASE, f)); // NOT:PATH dots
});
app.get('/7', (req, res) => {
  const f = req.query.f;
  if (f.includes('../')) return res.sendStatus(400);
  fs.readFileSync(path.join(BASE, f)); // SOFT:PATH dotslash
});
app.get('/8', (req, res) => {
  const f = req.query.f;
  if (f.includes('\\')) return res.sendStatus(400);
  fs.readFileSync(path.join(BASE, f)); // RUN:PATH backonly
});
app.get('/9', (req, res) => {
  const f = req.query.f;
  if (f.includes('/')) return res.sendStatus(400);
  if (f.includes('\\')) return res.sendStatus(400);
  fs.readFileSync(path.join(BASE, f)); // NOT:PATH bothbars
});
app.get('/10', (req, res) => {
  const f = req.query.f;
  if (f.includes('../')) return res.sendStatus(400);
  if (f.includes('..\\')) return res.sendStatus(400);
  fs.readFileSync(path.join(BASE, f)); // NOT:PATH bothways
});
app.get('/11', (req, res) => {
  const a = Buffer.from(req.query.q).toString('base64');
  const b = Buffer.from(a, 'base64').toString();
  exec('ls ' + b); // RUN:CMDI roundtrip
});
app.get('/12', (req, res) => {
  const a = Buffer.from(req.query.q).toString('base64');
  exec('ls ' + a); // NOT:CMDI coded
});
app.get('/13', (req, res) => {
  const a = encodeURIComponent(req.query.q);
  const b = decodeURIComponent(a);
  fs.readFileSync(BASE + '/' + b); // RUN:PATH codedpath
});
app.get('/14', (req, res) => {
  const q = req.query.q;
  const m = q.match(/^[a-z]+$/);
  if (!m) return res.sendStatus(400);
  exec('ls ' + q); // NOT:CMDI heldrx
});
app.get('/15', (req, res) => {
  const q = req.query.q;
  if (!/^[\w%]+$/.test(q)) return res.sendStatus(400);
  fs.readFileSync(BASE + '/' + decodeURIComponent(q)); // RUN:PATH checkdecodeinline
});
app.get('/16', (req, res) => {
  const q = req.query.q;
  if (q.includes('..')) return res.sendStatus(400);
  fs.readFileSync(BASE + '/' + decodeURIComponent(q)); // RUN:PATH dotsthendecode
});
app.get('/17', (req, res) => {
  const q = req.query.q;
  if (!/^[A-Za-z0-9]+$/.test(q)) return res.sendStatus(400);
  exec('ls ' + Buffer.from(q, 'base64').toString()); // RUN:CMDI coded64
});
app.listen(3000);
""",
    },
    'part_py': {
        'requirements.txt': """flask==3.0
""",
        'app.py': r"""import base64
import os
import re
from urllib.parse import unquote
from flask import Flask, abort, request
app = Flask(__name__)
BASE = '/srv/files'
MODE = os.environ.get('MODE')


@app.route('/1')
def f1():
    if MODE:
        data = ''
        if request.cookies:
            data = request.cookies.get('d')
    else:
        data = None
    os.system('ls ' + data) # RUN:CMDI refill
    return 'ok'


@app.route('/2')
def f2():
    if MODE:
        data = request.cookies.get('d')
        print(data)
        data = 'a'
    else:
        data = 'b'
    os.system('ls ' + data) # NOT:CMDI refixed
    return 'ok'


@app.route('/3')
def f3():
    q = request.args.get('q')
    if "'" in q:
        abort(400)
    os.system(f'ls {q}') # RUN:CMDI bare
    return 'ok'


@app.route('/4')
def f4():
    q = request.args.get('q')
    if "'" in q:
        abort(400)
    os.system(f"ls '{q}'") # NOT:CMDI fenced
    return 'ok'


@app.route('/5')
def f5():
    f = request.args.get('f')
    if '/' in f:
        abort(400)
    open(BASE + '/' + f) # SOFT:PATH slash
    return 'ok'


@app.route('/6')
def f6():
    f = request.args.get('f')
    if '..' in f:
        abort(400)
    open(BASE + '/' + f) # NOT:PATH dots
    return 'ok'


@app.route('/7')
def f7():
    f = request.args.get('f')
    if '../' in f:
        abort(400)
    open(BASE + '/' + f) # SOFT:PATH dotslash
    return 'ok'


@app.route('/8')
def f8():
    f = request.args.get('f')
    if '\\' in f:
        abort(400)
    open(BASE + '/' + f) # RUN:PATH backonly
    return 'ok'


@app.route('/9')
def f9():
    f = request.args.get('f')
    if '/' in f:
        abort(400)
    if '\\' in f:
        abort(400)
    open(BASE + '/' + f) # NOT:PATH bothbars
    return 'ok'


@app.route('/10')
def f10():
    f = request.args.get('f')
    if '../' in f:
        abort(400)
    if '..\\' in f:
        abort(400)
    open(BASE + '/' + f) # NOT:PATH bothways
    return 'ok'


@app.route('/11')
def f11():
    tmp = base64.b64encode(request.args.get('q').encode('utf-8'))
    bar = base64.b64decode(tmp).decode('utf-8')
    open(BASE + '/' + bar) # RUN:PATH roundtrip
    return 'ok'


@app.route('/12')
def f12():
    tmp = base64.b64encode(request.args.get('q').encode('utf-8')).decode('utf-8')
    open(BASE + '/' + tmp) # NOT:PATH coded
    return 'ok'


@app.route('/13')
def f13():
    raw = base64.b64decode(request.args.get('q'))
    tmp = base64.urlsafe_b64encode(raw).decode('ascii')
    open(BASE + '/' + tmp) # NOT:PATH earlier
    return 'ok'


@app.route('/14')
def f14():
    q = request.args.get('q')
    m = re.match(r'^[a-z]+\Z', q)
    if not m:
        abort(400)
    os.system('ls ' + q) # NOT:CMDI heldrx
    return 'ok'


@app.route('/15')
def f15():
    q = request.args.get('q')
    m = re.match(r'[a-z]+', q)
    if not m:
        abort(400)
    os.system('ls ' + q) # RUN:CMDI heldpart
    return 'ok'


@app.route('/16')
def f16():
    q = request.args.get('q')
    if not re.fullmatch(r'[\w%]+', q):
        abort(400)
    q = unquote(q)
    open(BASE + '/' + q) # RUN:PATH checkthendecode
    return 'ok'


@app.route('/17')
def f17():
    q = request.args.get('q')
    if not re.fullmatch(r'[\w%]+', q):
        abort(400)
    name = unquote(q)
    open(BASE + '/' + name) # RUN:PATH checkdecodeother
    return 'ok'


@app.route('/18')
def f18():
    q = request.args.get('q')
    if not re.fullmatch(r'\w+', q):
        abort(400)
    name = unquote(q)
    open(BASE + '/' + name) # NOT:PATH nopercent
    return 'ok'


@app.route('/19')
def f19():
    q = unquote(request.args.get('q'))
    if not re.fullmatch(r'\w+', q):
        abort(400)
    open(BASE + '/' + q) # NOT:PATH decodethencheck
    return 'ok'


@app.route('/20')
def f20():
    q = request.args.get('q')
    if q not in ('a%20b', 'c'):
        abort(400)
    open(BASE + '/' + unquote(q)) # NOT:PATH listdecode
    return 'ok'


""",
    },
    'part_java': {
        'pom.xml': """<project><artifactId>w</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/shop/Run.java': r"""package shop;

import java.io.*;
import java.net.URLDecoder;
import java.util.regex.*;
import javax.servlet.http.*;
import org.apache.commons.codec.binary.Base64;
import org.springframework.web.bind.annotation.*;

@RestController
public class Run {
    private static final String BASE = "/srv/files";
    private boolean on;
    private static final Pattern WORD = Pattern.compile("^[a-z]+$");
    private static final Pattern PART = Pattern.compile("[a-z]+");

    static boolean isValidName(String v) {
        boolean fine = false;
        Pattern p = Pattern.compile("^[\\w.]+$");
        Matcher m = p.matcher(v);
        if (m.find()) {
            return true;
        }
        return fine;
    }

    static boolean isValidServer(String v) {
        boolean fine = false;
        Pattern p = Pattern.compile("^[\\w.]+(\\s*;\\s*(cat|less)\\s*/etc/hosts)?$");
        Matcher m = p.matcher(v);
        if (m.find()) {
            return true;
        }
        return fine;
    }

    @GetMapping("/1")
    public void f1(HttpServletRequest req) throws Exception {
        String data;
        if (true) {
            data = "";
            {
                Cookie[] cs = req.getCookies();
                if (cs != null) {
                    data = cs[0].getValue();
                }
            }
        } else {
            data = null;
        }
        Runtime.getRuntime().exec("ls " + data); // RUN:CMDI refill
    }

    @GetMapping("/2")
    public void f2(HttpServletRequest req) throws Exception {
        String data;
        if (on) {
            data = req.getParameter("d");
            data = "a";
        } else {
            data = "b";
        }
        Runtime.getRuntime().exec("ls " + data); // NOT:CMDI refixed
    }

    @GetMapping("/3")
    public void f3(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (q.contains("'")) return;
        Runtime.getRuntime().exec("sh -c ls " + q); // RUN:CMDI bare
    }

    @GetMapping("/4")
    public void f4(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("/")) return;
        new FileInputStream(BASE + "/" + f); // SOFT:PATH slash
    }

    @GetMapping("/5")
    public void f5(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("..")) return;
        new FileInputStream(BASE + "/" + f); // NOT:PATH dots
    }

    @GetMapping("/6")
    public void f6(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("../")) return;
        new FileInputStream(BASE + "/" + f); // SOFT:PATH dotslash
    }

    @GetMapping("/7")
    public void f7(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("\\")) return;
        new FileInputStream(BASE + "/" + f); // RUN:PATH backonly
    }

    @GetMapping("/8")
    public void f8(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("/")) return;
        if (f.contains("\\")) return;
        new FileInputStream(BASE + "/" + f); // NOT:PATH bothbars
    }

    @GetMapping("/9")
    public void f9(HttpServletRequest req) throws Exception {
        String f = req.getParameter("f");
        if (f.contains("../")) return;
        if (f.contains("..\\")) return;
        new FileInputStream(BASE + "/" + f); // NOT:PATH bothways
    }

    @GetMapping("/10")
    public void f10(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        String bar = new String(
                Base64.decodeBase64(
                        Base64.encodeBase64(q.getBytes())));
        new FileInputStream(BASE + "/" + bar); // RUN:PATH roundtrip
    }

    @GetMapping("/11")
    public void f11(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        String bar = Base64.encodeBase64URLSafeString(q.getBytes());
        new FileInputStream(BASE + "/" + bar); // NOT:PATH coded
    }

    @GetMapping("/12")
    public void f12(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        Matcher m = WORD.matcher(q);
        if (!m.matches()) return;
        Runtime.getRuntime().exec("ls " + q); // NOT:CMDI heldrx
    }

    @GetMapping("/13")
    public void f13(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        Matcher m = PART.matcher(q);
        if (!m.find()) return;
        Runtime.getRuntime().exec("ls " + q); // RUN:CMDI heldpart
    }

    @GetMapping("/14")
    public void f14(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (!isValidName(q)) return;
        Runtime.getRuntime().exec("ls " + q); // NOT:CMDI helpgood
    }

    @GetMapping("/15")
    public void f15(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        boolean fine = isValidServer(q);
        if (fine) {
            Runtime.getRuntime().exec("ping " + q); // RUN:CMDI helpweak
        }
    }

    @GetMapping("/16")
    public void f16(HttpServletRequest req) throws Exception {
        String q = req.getParameter("q");
        if (q.contains("..")) return;
        String name = URLDecoder.decode(q, "UTF-8");
        new FileInputStream(BASE + "/" + name); // RUN:PATH checkthendecode
    }

}
""",
    },
    'part_go': {
        'go.mod': """module shop

go 1.22
""",
        'main.go': r"""package main

import (
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var base = "/srv/files"
var word = regexp.MustCompile("^[a-z]+$")
var mode = os.Getenv("MODE") != ""

func f1(w http.ResponseWriter, r *http.Request) {
	data := ""
	if mode {
		data = ""
		if v := r.FormValue("d"); v != "" {
			data = v
		}
	} else {
		data = "x"
	}
	exec.Command("sh", "-c", "ls "+data).Run() // RUN:CMDI refill
}

func f2(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "/") {
		return
	}
	os.Open(filepath.Join(base, f)) // SOFT:PATH slash
}

func f3(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "..") {
		return
	}
	os.Open(filepath.Join(base, f)) // NOT:PATH dots
}

func f4(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "../") {
		return
	}
	os.Open(filepath.Join(base, f)) // SOFT:PATH dotslash
}

func f5(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "\\") {
		return
	}
	os.Open(filepath.Join(base, f)) // RUN:PATH backonly
}

func f6(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "/") {
		return
	}
	if strings.Contains(f, "\\") {
		return
	}
	os.Open(filepath.Join(base, f)) // NOT:PATH bothbars
}

func f7(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	if strings.Contains(f, "../") {
		return
	}
	if strings.Contains(f, "..\\") {
		return
	}
	os.Open(filepath.Join(base, f)) // NOT:PATH bothways
}

func f8(w http.ResponseWriter, r *http.Request) {
	a := base64.StdEncoding.EncodeToString([]byte(r.FormValue("q")))
	b, _ := base64.StdEncoding.DecodeString(a)
	exec.Command("sh", "-c", "ls "+string(b)).Run() // RUN:CMDI roundtrip
}

func f9(w http.ResponseWriter, r *http.Request) {
	a := base64.StdEncoding.EncodeToString([]byte(r.FormValue("q")))
	exec.Command("sh", "-c", "ls "+a).Run() // NOT:CMDI coded
}

func f10(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if word.FindStringIndex(q) == nil {
		return
	}
	exec.Command("sh", "-c", "ls "+q).Run() // NOT:CMDI heldrx
}

func f11(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	if strings.Contains(q, "..") {
		return
	}
	name, _ := url.QueryUnescape(q)
	os.Open(base + "/" + name) // RUN:PATH checkthendecode
}

func main() {
	http.HandleFunc("/1", f1)
	http.HandleFunc("/2", f2)
	http.HandleFunc("/3", f3)
	http.HandleFunc("/4", f4)
	http.HandleFunc("/5", f5)
	http.HandleFunc("/6", f6)
	http.HandleFunc("/7", f7)
	http.HandleFunc("/8", f8)
	http.HandleFunc("/9", f9)
	http.HandleFunc("/10", f10)
	http.HandleFunc("/11", f11)
}
""",
    },
    'part_cs': {
        'shop.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>""",
        'Controllers/RunController.cs': r"""using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("run")]
public class RunController : ControllerBase {
    private readonly string root = "/srv/files";
    private readonly bool mode;

    [HttpGet("1")]
    public void F1() {
        string data;
        if (mode) {
            data = "";
            if (Request.Cookies.Count > 0) {
                data = Request.Cookies["d"];
            }
        } else {
            data = null;
        }
        Process.Start("cmd.exe", "/c dir " + data); // RUN:CMDI Refill
    }

    [HttpGet("2")]
    public void F2() {
        string f = Request.Query["f"];
        if (f.Contains("/")) return;
        System.IO.File.ReadAllText(Path.Combine(root, f)); // SOFT:PATH Slash
    }

    [HttpGet("3")]
    public void F3() {
        string f = Request.Query["f"];
        if (f.Contains("..")) return;
        System.IO.File.ReadAllText(Path.Combine(root, f)); // NOT:PATH Dots
    }

    [HttpGet("4")]
    public void F4() {
        string f = Request.Query["f"];
        if (f.Contains("../")) return;
        System.IO.File.ReadAllText(Path.Combine(root, f)); // SOFT:PATH Dotslash
    }

    [HttpGet("5")]
    public void F5() {
        string f = Request.Query["f"];
        if (f.Contains("\\")) return;
        System.IO.File.ReadAllText(Path.Combine(root, f)); // RUN:PATH Backonly
    }

    [HttpGet("6")]
    public void F6() {
        string f = Request.Query["f"];
        if (f.Contains("/")) return;
        if (f.Contains("\\")) return;
        System.IO.File.ReadAllText(Path.Combine(root, f)); // NOT:PATH Bothbars
    }

    [HttpGet("7")]
    public void F7() {
        string f = Request.Query["f"];
        if (f.Contains("../")) return;
        if (f.Contains("..\\")) return;
        System.IO.File.ReadAllText(Path.Combine(root, f)); // NOT:PATH Bothways
    }

    [HttpGet("8")]
    public void F8() {
        string q = Request.Query["q"];
        string a = Convert.ToBase64String(Encoding.UTF8.GetBytes(q));
        string b = Encoding.UTF8.GetString(Convert.FromBase64String(a));
        Process.Start("cmd.exe", "/c dir " + b); // RUN:CMDI Roundtrip
    }

    [HttpGet("9")]
    public void F9() {
        string q = Request.Query["q"];
        var m = Regex.Match(q, "^[a-z]+$");
        if (!m.Success) return;
        Process.Start("cmd.exe", "/c dir " + q); // NOT:CMDI Heldrx
    }

    [HttpGet("10")]
    public void F10() {
        string q = Request.Query["q"];
        var m = Regex.Match(q, "^[a-z]+");
        if (!m.Success) return;
        Process.Start("cmd.exe", "/c dir " + q); // RUN:CMDI Heldpart
    }

}
""",
    },
    'part_rb': {
        'Gemfile': """gem 'rails'
""",
        'config/routes.rb': """Rails.application.routes.draw do
  get '/1', to: 'run#x1'
  get '/2', to: 'run#x2'
  get '/3', to: 'run#x3'
  get '/4', to: 'run#x4'
  get '/5', to: 'run#x5'
  get '/6', to: 'run#x6'
  get '/7', to: 'run#x7'
  get '/8', to: 'run#x8'
  get '/9', to: 'run#x9'
end
""",
        'app/controllers/run_controller.rb': r"""class RunController < ApplicationController
  BASE = '/srv/files'
  MODE = ENV['MODE']

  def x1
    if MODE
      data = ''
      if params[:d]
        data = params[:d]
      end
    else
      data = nil
    end
    system("ls #{data}") # RUN:CMDI refill
    head :ok
  end

  def x2
    f = params[:f]
    return if f.include?('/')
    File.read(File.join(BASE, f)) # SOFT:PATH slash
    head :ok
  end

  def x3
    f = params[:f]
    return if f.include?('..')
    File.read(File.join(BASE, f)) # NOT:PATH dots
    head :ok
  end

  def x4
    f = params[:f]
    return if f.include?('../')
    File.read(File.join(BASE, f)) # SOFT:PATH dotslash
    head :ok
  end

  def x5
    f = params[:f]
    return if f.include?('\\')
    File.read(File.join(BASE, f)) # RUN:PATH backonly
    head :ok
  end

  def x6
    f = params[:f]
    return if f.include?('/')
    return if f.include?('\\')
    File.read(File.join(BASE, f)) # NOT:PATH bothbars
    head :ok
  end

  def x7
    f = params[:f]
    return if f.include?('../')
    return if f.include?('..\\')
    File.read(File.join(BASE, f)) # NOT:PATH bothways
    head :ok
  end

  def x8
    a = Base64.strict_encode64(params[:q])
    b = Base64.strict_decode64(a)
    system("ls #{b}") # RUN:CMDI roundtrip
    head :ok
  end

  def x9
    q = params[:q]
    m = /\A[a-z]+\z/.match(q)
    return unless m
    system("ls #{q}") # NOT:CMDI heldrx
    head :ok
  end

end
""",
    },
    'part_kt': {
        'build.gradle.kts': """plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/main/kotlin/shop/Run.kt': r"""package shop

import java.io.File
import java.util.regex.Pattern
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*

const val BASE = "/srv/files"
val WORD: Pattern = Pattern.compile("^[a-z]+$")

fun <T> pick(x: T): T = x

@RestController
class Run(private val mode: Boolean) {
    @GetMapping("/1")
    fun f1(req: HttpServletRequest) {
        var data: String?
        if (mode) {
            data = ""
            if (req.getParameter("d") != null) {
                data = req.getParameter("d")
            }
        } else {
            data = null
        }
        Runtime.getRuntime().exec("ls " + data) // RUN:CMDI refill
    }

    @GetMapping("/2")
    fun f2(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("/")) return
        File(BASE, f).readText() // SOFT:PATH slash
    }

    @GetMapping("/3")
    fun f3(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("..")) return
        File(BASE, f).readText() // NOT:PATH dots
    }

    @GetMapping("/4")
    fun f4(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("../")) return
        File(BASE, f).readText() // SOFT:PATH dotslash
    }

    @GetMapping("/5")
    fun f5(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("\\")) return
        File(BASE, f).readText() // RUN:PATH backonly
    }

    @GetMapping("/6")
    fun f6(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("/")) return
        if (f.contains("\\")) return
        File(BASE, f).readText() // NOT:PATH bothbars
    }

    @GetMapping("/7")
    fun f7(req: HttpServletRequest) {
        val f = req.getParameter("f")
        if (f.contains("../")) return
        if (f.contains("..\\")) return
        File(BASE, f).readText() // NOT:PATH bothways
    }

    @GetMapping("/8")
    fun f8(req: HttpServletRequest) {
        val q = req.getParameter("q")
        val m = WORD.matcher(q)
        if (!m.matches()) return
        Runtime.getRuntime().exec("ls " + q) // NOT:CMDI heldrx
    }

    @GetMapping("/9")
    fun f9(req: HttpServletRequest) {
        val q = pick<String>(req.getParameter("q"))
        Runtime.getRuntime().exec("ls " + q) // RUN:CMDI generic
    }

    @GetMapping("/10")
    fun f10(req: HttpServletRequest) {
        Runtime.getRuntime().exec(pick<String>(req.getParameter("q"))) // RUN:CMDI genericin
    }

}
""",
    },
    'part_php': {
        'composer.json': """{}""",
        'refill.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
if (MODE) {
    $data = '';
    if (isset($_COOKIE['d'])) {
        $data = $_COOKIE['d'];
    }
} else {
    $data = null;
}
system('ls ' . $data); // RUN:CMDI refill
""",
        'bare.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$q = $_POST['q'];
if (strchr($q, "'")) {
    exit;
}
$sql = "SELECT a FROM b WHERE n = $q";
$r = mysqli_query($conn, $sql); // RUN:SQLI bare
""",
        'fenced.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$q = $_POST['q'];
if (strpos($q, "'") !== false) {
    exit;
}
$sql = "SELECT a FROM b WHERE n = '$q'";
$r = mysqli_query($conn, $sql); // NOT:SQLI fenced
""",
        'glued.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$q = $_POST['q'];
if (strpos($q, "'") !== false) {
    exit;
}
$r = mysqli_query($conn, "SELECT a FROM b WHERE n = '" . $q . "'"); // NOT:SQLI glued
""",
        'gluedbare.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$q = $_POST['q'];
if (strpos($q, "'") !== false) {
    exit;
}
$r = mysqli_query($conn, "SELECT a FROM b WHERE n = " . $q); // RUN:SQLI gluedbare
""",
        'slash.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$f = $_GET['f'];
if (strpos($f, '/') !== false) exit;
readfile(BASE . '/' . $f); // SOFT:PATH slash
""",
        'dots.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$f = $_GET['f'];
if (strpos($f, '..') !== false) exit;
readfile(BASE . '/' . $f); // NOT:PATH dots
""",
        'dotslash.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$f = $_GET['f'];
if (strpos($f, '../') !== false) exit;
readfile(BASE . '/' . $f); // SOFT:PATH dotslash
""",
        'backonly.php': r"""<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$f = $_GET['f'];
if (strpos($f, '\\') !== false) exit;
readfile(BASE . '/' . $f); // RUN:PATH backonly
""",
        'bothbars.php': r"""<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$f = $_GET['f'];
if (strpos($f, '/') !== false) exit;
if (strpos($f, '\\') !== false) exit;
readfile(BASE . '/' . $f); // NOT:PATH bothbars
""",
        'bothways.php': r"""<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$f = $_GET['f'];
if (strpos($f, '../') !== false) exit;
if (strpos($f, '..\\') !== false) exit;
readfile(BASE . '/' . $f); // NOT:PATH bothways
""",
        'roundtrip.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$a = base64_encode($_GET['q']);
$b = base64_decode($a);
system('ls ' . $b); // RUN:CMDI roundtrip
""",
        'coded.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$a = base64_encode($_GET['q']);
system('ls ' . $a); // NOT:CMDI coded
""",
        'checkthendecode.php': """<?php
const BASE = '/srv/files';
const MODE = 1;
$conn = mysqli_connect('db', 'u', getenv('P'));
$q = $_GET['q'];
if (!preg_match('/^[a-z0-9]+$/D', $q)) exit;
$cmd = base64_decode($q);
system('ls ' . $cmd); // RUN:CMDI checkthendecode
""",
    },
    'lam_kt': {
        'build.gradle.kts': 'plugins { kotlin("jvm") }\ndependencies { implementation("io.ktor:ktor-server-core:2.3.0") }\n',
        'src/main/kotlin/App.kt': r"""package kl
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.sql.Connection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

val MODES = setOf("fast", "slow")

fun Application.module(db: Connection) {
    routing {
        get("/a") {
            val m = call.request.queryParameters["m"] ?: ""
            Runtime.getRuntime().exec("run " + m) // RUN:CMDI a_plain
            call.respondText("ok")
        }
        get("/b") {
            val m = call.request.queryParameters["m"] ?: ""
            if (m !in MODES) return@get call.respond(HttpStatusCode.BadRequest)
            Runtime.getRuntime().exec("run " + m) // NOT:CMDI b_not_in_set
            call.respondText("ok")
        }
        get("/c") {
            val m = call.request.queryParameters["m"] ?: ""
            if (m != "fast" && m != "slow") {
                call.respond(HttpStatusCode.BadRequest)
                return@get
            }
            Runtime.getRuntime().exec("run " + m) // NOT:CMDI c_two_values
            call.respondText("ok")
        }
        get("/d") {
            val m = call.request.queryParameters["m"] ?: ""
            if (!m.matches(Regex("[a-z0-9]+"))) return@get call.respond(HttpStatusCode.BadRequest)
            Runtime.getRuntime().exec("run " + m) // NOT:CMDI d_regex
            call.respondText("ok")
        }
        get("/e") {
            val m = call.request.queryParameters["m"] ?: ""
            if (m.isEmpty()) return@get call.respond(HttpStatusCode.BadRequest)
            Runtime.getRuntime().exec("run " + m) // RUN:CMDI e_only_empty
            call.respondText("ok")
        }
        get("/f") {
            val m = call.request.queryParameters["m"] ?: ""
            if (m !in MODES) call.respond(HttpStatusCode.BadRequest)
            Runtime.getRuntime().exec("run " + m) // RUN:CMDI f_goes_on
        }
        get("/g") {
            val name = call.request.queryParameters["name"] ?: ""
            if (name.contains("..") || name.contains("/") || name.contains("\\")) return@get call.respond(HttpStatusCode.BadRequest)
            call.respondFile(File("/data/" + name)) // NOT:PATH g_no_way_up
        }
        get("/h") {
            val name = call.request.queryParameters["name"] ?: ""
            call.respondFile(File("/data/" + name)) // RUN:PATH h_plain
        }
        get("/i") {
            val m = call.request.queryParameters["m"] ?: ""
            withContext(Dispatchers.IO) {
                if (m !in MODES) return@withContext
                Runtime.getRuntime().exec("run " + m) // NOT:CMDI i_inner_lambda
            }
            call.respondText("ok")
        }
        get("/j") {
            val m = call.request.queryParameters["m"] ?: ""
            withContext(Dispatchers.IO) {
                if (m !in MODES) return@withContext
                println("known")
            }
            Runtime.getRuntime().exec("run " + m) // RUN:CMDI j_checked_elsewhere
            call.respondText("ok")
        }
        get("/k") {
            val col = call.request.queryParameters["sort"] ?: "id"
            require(col in setOf("id", "name")) { "bad column" }
            db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + col) // NOT:SQLI k_require
            call.respondText("ok")
        }
        get("/l") {
            val col = call.request.queryParameters["sort"] ?: "id"
            db.createStatement().executeQuery("SELECT * FROM t ORDER BY " + col) // RUN:SQLI l_plain
            call.respondText("ok")
        }
        get("/m") {
            val m = call.request.queryParameters["m"] ?: ""
            when (m) {
                "fast", "slow" -> Runtime.getRuntime().exec("run " + m) // NOT:CMDI m_when_arm
                else -> call.respond(HttpStatusCode.BadRequest)
            }
        }
        get("/n") {
            call.request.queryParameters["m"]?.let { m ->
                if (m !in MODES) return@let
                Runtime.getRuntime().exec("run " + m) // NOT:CMDI n_let
            }
            call.respondText("ok")
        }
        get("/o") {
            call.request.queryParameters["m"]?.let { m ->
                Runtime.getRuntime().exec("run " + m) // RUN:CMDI o_let_plain
            }
            call.respondText("ok")
        }
        get("/p") {
            val m = call.request.queryParameters["m"] ?: return@get call.respond(HttpStatusCode.BadRequest)
            val ok = m in MODES
            if (!ok) return@get call.respond(HttpStatusCode.BadRequest)
            Runtime.getRuntime().exec("run " + m) // NOT:CMDI p_named_answer
            call.respondText("ok")
        }
        get("/q") {
            val m = call.request.queryParameters["m"] ?: ""
            val real = File("/data", m).canonicalFile
            if (!real.path.startsWith("/data/")) return@get call.respond(HttpStatusCode.NotFound)
            call.respondFile(real) // NOT:PATH q_canonical
        }
        get("/r") {
            val m = call.request.queryParameters["m"] ?: ""
            listOf(1, 2).forEach { i ->
                if (i == 2) return@forEach
                Runtime.getRuntime().exec("run " + m) // RUN:CMDI r_other_condition
            }
            call.respondText("ok")
        }
    }
}
""",
    },
}
