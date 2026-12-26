"""이름 없는 함수와 필드에 담은 함수, C# 의 확장 메서드 안에 적은 위험한 코드를 찾고 진입점까지 잇는가

  app.MapGet("/a", (string q, Db db) => db.Boats.FromSqlRaw("…" + q));      본문이 통째로 호출 하나인 람다
  public static Route all = (req, res) -> jdbc.queryForList("…");           필드에 담은 처리 함수
  _db.SearchBoats(q)                                                         확장 메서드: 첫 인자가 받는 쪽이다"""
import json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
sys.stdout.reconfigure(encoding="utf-8")
import tmpdir

SRC = {
    "arrow": {
        "a.js": r'''
const express = require('express'); const cp = require('child_process');
const app = express();
app.get('/a', (req, res) => cp.exec('ls ' + req.query.q));
app.get('/b', (req, res) => { cp.exec('ls ' + req.query.q); });
''',
        "Api.csproj": r'''
<Project Sdk="Microsoft.NET.Sdk.Web"></Project>
''',
        "J.java": r'''
class J { Function<String, Object> f = q -> jdbc.queryForList("select " + q); void g(List<String> x) { x.forEach(q -> jdbc.execute("delete " + q)); } }
''',
        "K.kt": r'''
fun find(q: String) = db.rawQuery("select " + q, null)
val f = { q: String -> db.rawQuery("select " + q, null) }
fun g(x: List<String>) { x.forEach { db.execSQL("delete " + it) } }
''',
        "p.php": r'''
<?php
$f = fn($q) => DB::select("select " . $q);
array_map(fn($q) => DB::statement("delete " . $q), $_GET['x']);
''',
        "Program.cs": r'''
var app = builder.Build();
app.MapGet("/a", (string q, BoatDb db) => db.Boats.FromSqlRaw("select * from boat where name = '" + q + "'").ToList());
app.MapGet("/b", (string q, BoatDb db) => { return db.Boats.FromSqlRaw("select * from boat where name = '" + q + "'").ToList(); });
app.Run();
public class BoatRepo
{
    private readonly BoatDb _db;
    public List<Boat> Find(string q) => _db.Boats.FromSqlRaw("select * from boat where name = '" + q + "'").ToList();
}
''',
    },
    "fld": {
        "App.java": r'''
package app;
import static spark.Spark.*;
public class App {
    public static void main(String[] args) {
        get("/books", BookController.fetchAll);
        get("/books/:id", BookController.fetchOne);
        delete("/books/:id", new BookController().drop);
    }
}
''',
        "BookController.java": r'''
package app;
import spark.*;
public class BookController {
    static final Map<String, String> OPEN = Map.of("a", "b");
    public static Route fetchAll = (Request request, Response response) -> {
        return jdbc.queryForList("select * from book where name = '" + request.queryParams("q") + "'");
    };
    public static final Route fetchOne = (request, response) -> jdbc.queryForMap("select * from book where id = " + request.params("id"));
    private final Handler drop = new Handler() {
        @Override public void handle(Context ctx) { jdbc.execute("delete from book where id = " + ctx.pathParam("id")); }
    };
    static { Runtime.getRuntime().exec("ls"); }
}
''',
    },
    "csx": {
        "App.csproj": r'''
<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>
''',
        "Ext.cs": r'''
namespace Harbor;
public static class DbExt {
    public static List<Boat> SearchBoats(this HarborContext db, string name) {
        return db.Boats.FromSqlRaw("select * from boats where name = '" + name + "'").ToList();
    }
    public static string Quote(this string s, string mark) {
        return mark + s + mark;
    }
}
public class BoatController : ControllerBase {
    private readonly HarborContext _db;
    [HttpGet("/boats")]
    public IActionResult Find(string q) {
        return Ok(_db.SearchBoats(q));
    }
    [HttpGet("/fixed")]
    public IActionResult Fixed(string q) {
        return Ok(_db.SearchBoats("tide"));
    }
}
''',
    },
}
# IN 진입점까지 이어진다 · OUT 부르는 곳이 없다
WANT = {"arrow": {"Program.cs:2": "IN", "Program.cs:3": "IN", "Program.cs:8": "OUT", "a.js:3": "IN", "a.js:4": "IN", "J.java:1": "OUT", "K.kt:1": "OUT", "K.kt:2": "OUT", "K.kt:3": "OUT", "p.php:2": "IN", "p.php:3": "IN"}, "fld": {"BookController.java:6": "IN", "BookController.java:8": "IN"}, "csx": {"Ext.cs:4": "IN"}}


def main() -> int:
    td, bad, n = tmpdir.make("ca_lambda_"), 0, 0
    for name, files in SRC.items():
        for f, text in files.items():
            (td / name / "src").mkdir(parents=True, exist_ok=True)
            (td / name / "src" / f).write_text(text.lstrip("\n"), encoding="utf-8")
        r = subprocess.run([sys.executable, "-W", "ignore", str(HERE.parent / "cli.py"), "analyze", str(td / name / "src"), "--out", str(td / name / "out"), "--workers", "1"], cwd=str(HERE.parent),
                           capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
        try:
            got = {f"{c['file'].rsplit('/', 1)[-1]}:{at['line']}": c for c in json.loads((td / name / "out" / "candidates.json").read_text(encoding="utf-8")) if c["type"] == "INJECTION"
                   for at in (c, *(c.get("also") or ()))}            # 한 자리에 묶인 줄(also)도 찾은 것이다
        except OSError:
            print("분석 실패\n" + (r.stdout + r.stderr)[-2000:])
            return 1
        for at, want in WANT[name].items():
            n += 1
            have = "없음" if at not in got else "OUT" if got[at]["facts"]["verdict"] == "NO_CALLER" else "IN"
            if have != want:
                bad += 1
                print(f"  ✘ {name} {at}: {want} 인데 {have}")
        if name == "csx" and any("/fixed" in json.dumps(c["facts"].get("path"), ensure_ascii=False) for c in got.values()):
            bad += 1
            print("  ✘ csx: 정해진 값을 넘기는 /fixed 를 이어진 것으로 보았다")
    print(f"이름 없는 함수 안의 위험한 코드: {n}곳 가운데 틀린 것 {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
