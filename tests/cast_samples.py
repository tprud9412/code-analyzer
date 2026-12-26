"""형을 바꿔 쓴 자리의 표본: (o as Opts).cmd = q · ((Calm) o).work(q) · o.(*Opts).Cmd. RUN 은 보낸 값이 명령에 닿는 줄, NOT 은 닿지 않는 줄"""

SRC = {
    'k_ts': {
        'package.json': """{"name": "k_ts", "dependencies": {"express": "4"}}""",
        'read.ts': """import express, { Request, Response } from 'express';
import { exec } from 'child_process';
const app = express();
app.use(express.json());
interface Opts { cmd: string; note: string }
app.get('/r1', (req: Request, res: Response) => { exec('ls ' + (req.query.q as string)); res.end(); }); // RUN as
app.get('/r2', (req: Request, res: Response) => { exec('ls ' + (req.query as any).q); res.end(); }); // RUN boxas
app.get('/r3', (req: Request, res: Response) => { exec('ls ' + (req as any).body.name); res.end(); }); // RUN reqas
app.get('/r4', (req: Request, res: Response) => { exec('ls ' + <string>req.query.q); res.end(); }); // RUN angle
app.get('/r5', (req: Request, res: Response) => { exec('ls ' + req.query!.q); res.end(); }); // RUN bang
app.post('/r6', (req: Request, res: Response) => { const b = req.body as Opts; exec('ls ' + b.cmd); res.end(); }); // RUN whole
app.post('/r7', (req: Request, res: Response) => { const { cmd } = req.body as Opts; exec('ls ' + cmd); res.end(); }); // RUN take
app.post('/r8', (req: Request, res: Response) => { const b = (req.body satisfies unknown) as Record<string, string>; exec('ls ' + b['cmd']); res.end(); }); // RUN satis
app.post('/r9', (req: Request, res: Response) => { const b = req.body as unknown as Opts; exec('ls ' + b.cmd!); res.end(); }); // RUN twice
app.post('/n1', (req: Request, res: Response) => { const b = { cmd: 'pwd' } as Opts; exec('ls ' + b.cmd); res.end(); }); // NOT fixed
app.post('/n2', (req: Request, res: Response) => { const b = req.body as Opts; exec('ls ' + (b.cmd ? 'a' : 'b')); res.end(); }); // NOT pick
export default app;
""",
        'write.ts': """import express, { Request, Response } from 'express';
import { exec } from 'child_process';
const app = express();
app.use(express.json());
interface Opts { cmd: string; note: string }
app.post('/w1', (req: Request, res: Response) => { const o: any = {}; (o as Opts).cmd = req.body.cmd; exec('ls ' + o.cmd); res.end(); }); // RUN dot
app.post('/w2', (req: Request, res: Response) => { const o: any = {}; (o as Record<string, string>)['cmd'] = req.body.cmd; exec('ls ' + o.cmd); res.end(); }); // RUN key
app.post('/w3', (req: Request, res: Response) => { const o: any = {}; o.cmd = req.body.cmd; exec('ls ' + (o as Opts).cmd); res.end(); }); // RUN readdot
app.post('/w4', (req: Request, res: Response) => { const o: any = {}; o.cmd = req.body.cmd; exec('ls ' + (o as Record<string, string>)['cmd']); res.end(); }); // RUN readkey
app.post('/w5', (req: Request, res: Response) => { const o: any = {}; (<Opts>o).cmd = req.body.cmd; exec('ls ' + o.cmd); res.end(); }); // RUN angle
app.post('/w6', (req: Request, res: Response) => { const o: any = {}; o!.cmd = req.body.cmd; exec('ls ' + o.cmd); res.end(); }); // RUN bang
app.post('/w7', (req: Request, res: Response) => { const o: any = {}; for (const k of Object.keys(req.body)) { (o as Record<string, any[]>)[k] = req.body[k]; } exec('ls ' + o.cmd); res.end(); }); // RUN loop
app.post('/v1', (req: Request, res: Response) => { const o: any = { cmd: 'pwd' }; (o as Opts).note = req.body.note; exec('ls ' + o.cmd); res.end(); }); // NOT dot
app.post('/v2', (req: Request, res: Response) => { const o: any = { cmd: 'pwd' }; (o as Record<string, string>)['note'] = req.body.note; exec('ls ' + o.cmd); res.end(); }); // NOT key
app.post('/v3', (req: Request, res: Response) => { const o: any = { cmd: 'pwd' }; o.note = req.body.note; exec('ls ' + (o as Opts).cmd); res.end(); }); // NOT readdot
app.post('/v4', (req: Request, res: Response) => { const o: any = { cmd: 'pwd' }; o.note = req.body.note; exec('ls ' + (o as Record<string, string>)['cmd']); res.end(); }); // NOT readkey
export default app;
""",
        'call.ts': """import express, { Request, Response } from 'express';
import { exec } from 'child_process';
const app = express();
app.use(express.json());
interface Opts { cmd: string; note: string }
class Runner {
  private line = '';
  set(v: string) { (this as any).line = v; }
  go() { exec('ls ' + this.line); } // RUN field
}
function run(o: Opts) { exec('ls ' + o.cmd); } // RUN param
function safe(o: Opts) { exec('ls ' + o.cmd); } // NOT param
function items(list: unknown) { for (const x of list as string[]) { exec('ls ' + x); } } // RUN loop
function each(list: unknown) { (list as Opts[]).forEach((x) => exec('ls ' + x.cmd)); } // RUN each
function mapped(list: unknown) { const all = (list as Opts[]).map((x) => (x as Opts).cmd); exec('ls ' + all.join(' ')); } // RUN mapped
app.post('/c1', (req: Request, res: Response) => { const r = new Runner(); r.set(req.body.q as string); r.go(); res.end(); });
app.post('/c2', (req: Request, res: Response) => { run(req.body as Opts); res.end(); });
app.post('/c3', (req: Request, res: Response) => { safe({ cmd: 'pwd', note: req.body.note } as Opts); res.end(); });
app.post('/c4', (req: Request, res: Response) => { items(req.body.list); each(req.body.list); mapped(req.body.list); res.end(); });
export default app;
""",
    },
    'k_kt': {
        'build.gradle.kts': """plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/A.kt': """import org.springframework.web.bind.annotation.*
class Opts(var cmd: String = "", var note: String = "")
@RestController
class A {
    @PostMapping("/a") fun a(@RequestBody b: Any): String { val m = b as Map<String, String>; Runtime.getRuntime().exec("ls " + m["cmd"]); return "" } // RUN whole
    @PostMapping("/b") fun b(@RequestBody b: Map<String, Any>): String { Runtime.getRuntime().exec("ls " + (b["cmd"] as String)); return "" } // RUN as
    @PostMapping("/c") fun c(@RequestBody b: Map<String, Any>): String { val c = b["cmd"] as? String ?: "pwd"; Runtime.getRuntime().exec("ls " + c); return "" } // RUN safeas
    @PostMapping("/d") fun d(@RequestBody b: Map<String, String>): String { val o: Any = Opts(); (o as Opts).cmd = b["cmd"]!!; Runtime.getRuntime().exec("ls " + o.cmd); return "" } // RUN write
    @PostMapping("/e") fun e(@RequestBody b: Map<String, String>): String { val m: Any = HashMap<String, String>(); (m as MutableMap<String, String>)["cmd"] = b["q"]!!; Runtime.getRuntime().exec("ls " + m["cmd"]); return "" } // RUN box
    @PostMapping("/f") fun f(@RequestBody b: Map<String, String>): String { val o: Any = Opts(cmd = "pwd"); (o as Opts).note = b["cmd"]!!; Runtime.getRuntime().exec("ls " + o.cmd); return "" } // NOT write
}
""",
    },
    'k_cs': {
        'App.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
""",
        'QController.cs': """using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using System.Collections.Generic;
public class Opts { public string Cmd { get; set; } public string Note { get; set; } }
[ApiController]
public class QController : ControllerBase {
    [HttpPost("/a")] public string A([FromBody] object b) { var o = (Opts)b; Process.Start("sh", "-c " + o.Cmd); return ""; } // RUN whole
    [HttpPost("/b")] public string B([FromBody] object b) { var o = b as Opts; Process.Start("sh", "-c " + o.Cmd); return ""; } // RUN as
    [HttpPost("/c")] public string C([FromBody] Opts b) { object o = new Opts(); ((Opts)o).Cmd = b.Cmd; Process.Start("sh", "-c " + ((Opts)o).Cmd); return ""; } // RUN write
    [HttpPost("/d")] public string D([FromBody] Opts b) { object m = new Dictionary<string, string>(); ((Dictionary<string, string>)m)["cmd"] = b.Cmd; Process.Start("sh", "-c " + ((Dictionary<string, string>)m)["cmd"]); return ""; } // RUN box
    [HttpPost("/e")] public string E([FromBody] Opts b) { object o = new Opts { Cmd = "pwd" }; (o as Opts).Note = b.Note; Process.Start("sh", "-c " + (o as Opts).Cmd); return ""; } // NOT write
}
""",
    },
    'k_java': {
        'pom.xml': """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/J.java': """import org.springframework.web.bind.annotation.*;
import java.util.*;
@RestController
public class J {
    static class Opts { String cmd; String note; public void setCmd(String c) { cmd = c; } public String getCmd() { return cmd; } public void setNote(String c) { note = c; } }
    @PostMapping("/a") public String a(@RequestBody Object b) throws Exception { Map<String, Object> m = (Map<String, Object>) b; Runtime.getRuntime().exec("ls " + (String) m.get("cmd")); return ""; } // RUN whole
    @PostMapping("/b") public String b(@RequestBody Opts b) throws Exception { Object o = new Opts(); ((Opts) o).cmd = b.cmd; Runtime.getRuntime().exec("ls " + ((Opts) o).cmd); return ""; } // RUN write
    @PostMapping("/c") public String c(@RequestBody Map<String, String> b) throws Exception { Object m = new HashMap<String, String>(); ((Map<String, String>) m).put("cmd", b.get("q")); Runtime.getRuntime().exec("ls " + ((Map<String, String>) m).get("cmd")); return ""; } // RUN box
    @PostMapping("/d") public String d(@RequestBody Map<String, String> b) throws Exception { Object m = new HashMap<String, String>(); ((Map<String, String>) m).put("note", b.get("q")); ((Map<String, String>) m).put("cmd", "pwd"); Runtime.getRuntime().exec("ls " + ((Map<String, String>) m).get("cmd")); return ""; } // NOT box
}
""",
    },
    'k_go': {
        'go.mod': """module k
""",
        'a.go': """package main
import ("encoding/json"; "net/http"; "os/exec")
type Opts struct { Cmd string; Note string }
func a(w http.ResponseWriter, r *http.Request) { var m map[string]interface{}; json.NewDecoder(r.Body).Decode(&m); exec.Command("sh", "-c", m["cmd"].(string)).Run() } // RUN as
func b(w http.ResponseWriter, r *http.Request) { var o interface{} = &Opts{}; o.(*Opts).Cmd = r.FormValue("q"); exec.Command("sh", "-c", o.(*Opts).Cmd).Run() } // RUN write
func c(w http.ResponseWriter, r *http.Request) { var o interface{} = &Opts{Cmd: "pwd"}; o.(*Opts).Note = r.FormValue("q"); exec.Command("sh", "-c", o.(*Opts).Cmd).Run() } // NOT write
func main() { http.HandleFunc("/a", a); http.HandleFunc("/b", b); http.HandleFunc("/c", c); http.ListenAndServe(":1", nil) }
""",
    },
    'm_ts': {
        'package.json': """{"name": "m_ts", "dependencies": {"express": "4"}}""",
        'src/a.ts': """import { exec } from 'child_process';
export class Danger { work(v: string) { exec('ls ' + v); } } // RUN danger
""",
        'src/b.ts': """import { exec } from 'child_process';
export class Calm { work(v: string) { exec('ls ' + v); } } // NOT calm
""",
        'src/app.ts': """import express from 'express';
import { Danger } from './a';
import { Calm } from './b';
const app = express();
const box: Record<string, unknown> = {};
app.get('/a', (req, res) => { (box['x'] as Danger).work(req.query.q as string); res.end(); });
app.get('/b', (req, res) => { const c = box['y'] as Calm; c.work('fixed'); res.end(); });
app.get('/c', (req, res) => { const d = box['x'] as Danger; d.work(req.query.q as string); res.end(); });
""",
    },
    'm_java': {
        'pom.xml': """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>""",
        'src/main/java/Danger.java': """public class Danger { public void work(String v) throws Exception { Runtime.getRuntime().exec("ls " + v); } } // RUN danger
""",
        'src/main/java/Calm.java': """public class Calm { public void work(String v) throws Exception { Runtime.getRuntime().exec("ls " + v); } } // NOT calm
""",
        'src/main/java/Web.java': """import org.springframework.web.bind.annotation.*;
@RestController
public class Web {
    Object x, y;
    @GetMapping("/a") public String a(@RequestParam String q) throws Exception { ((Danger) x).work(q); ((Calm) y).work("fixed"); return ""; }
}
""",
    },
    'm_cs': {
        'App.csproj': """<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
""",
        'Danger.cs': """using System.Diagnostics;
public class Danger { public void Work(string v) { Process.Start("sh", "-c " + v); } } // RUN danger
""",
        'Calm.cs': """using System.Diagnostics;
public class Calm { public void Work(string v) { Process.Start("sh", "-c " + v); } } // NOT calm
""",
        'WebController.cs': """using Microsoft.AspNetCore.Mvc;
[ApiController]
public class WebController : ControllerBase {
    object x, y;
    [HttpGet("/a")] public string A(string q) { ((Danger)x).Work(q); (y as Calm).Work("fixed"); return ""; }
    [HttpGet("/b")] public string B(string q) { var d = (Danger)x; d.Work(q); var c = y as Calm; c.Work("fixed"); return ""; }
}
""",
    },
    'm_kt': {
        'build.gradle.kts': """plugins { kotlin("jvm") }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }
""",
        'src/Danger.kt': """class Danger { fun work(v: String) { Runtime.getRuntime().exec("ls " + v) } } // RUN danger
""",
        'src/Calm.kt': """class Calm { fun work(v: String) { Runtime.getRuntime().exec("ls " + v) } } // NOT calm
""",
        'src/Web.kt': """import org.springframework.web.bind.annotation.*
@RestController
class Web(val x: Any, val y: Any) {
    @GetMapping("/a") fun a(@RequestParam q: String): String { (x as Danger).work(q); (y as Calm).work("fixed"); return "" }
    @GetMapping("/b") fun b(@RequestParam q: String): String { val d = x as Danger; d.work(q); val c = y as? Calm; c?.work("fixed"); return "" }
}
""",
    },
    'm_go': {
        'go.mod': """module m
""",
        'danger.go': """package main
import "os/exec"
type Danger struct{}
func (d *Danger) Work(v string) { exec.Command("sh", "-c", v).Run() } // RUN danger
""",
        'calm.go': """package main
import "os/exec"
type Calm struct{}
func (d *Calm) Work(v string) { exec.Command("sh", "-c", v).Run() } // NOT calm
""",
        'main.go': """package main
import "net/http"
var x, y interface{}
func a(w http.ResponseWriter, r *http.Request) { x.(*Danger).Work(r.FormValue("q")); y.(*Calm).Work("fixed") }
func b(w http.ResponseWriter, r *http.Request) { d := x.(*Danger); d.Work(r.FormValue("q")); if c, ok := y.(*Calm); ok { c.Work("fixed") } }
func main() { http.HandleFunc("/a", a); http.HandleFunc("/b", b); http.ListenAndServe(":1", nil) }
""",
    },
}
