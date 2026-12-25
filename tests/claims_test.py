"""쿠키·헤더로 사람이나 권한을 정하는 자리: 손님이 고쳐 보낼 수 있는 값인가

  python tests/claims_test.py

주소에 bad 가 있으면 짚어야 하고 good 이면 짚으면 안 된다. 미들웨어·필터·데코레이터처럼 함께 쓰는 코드가 읽으면 그 자리에 하나만 만든다.
"""
import json, os, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import tmpdir

SETS: dict = {}
NOW: dict = {}


def begin(name: str) -> None:
    """이 다음에 적는 파일은 이 묶음의 것이다. 폴더 하나가 저장소 하나"""
    global NOW
    NOW = SETS.setdefault(name, {})


def w(p: str, t: str) -> None:
    NOW[p] = t.strip("\n") + "\n"


def run(td: Path, name: str) -> list:
    for p, t in SETS[name].items():
        f = td / name / p
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(t, encoding="utf-8")
    out = td / f"o_{name}"
    r = subprocess.run([sys.executable, "-W", "ignore", str(HERE.parent / "cli.py"), "analyze", str(td / name), "--out", str(out), "--workers", "2"], cwd=str(HERE.parent),
                       capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "CA_NO_HISTORY": "1", "PYTHONIOENCODING": "utf-8"})
    said = r.stdout + r.stderr
    if "Traceback" in said or "판정을 돕는 함수가" in said or not (out / "candidates.json").exists():
        print("분석 실패\n" + said[-2000:])
        sys.exit(1)
    return [{**c, "_in": f} for f in ("candidates", "candidates_low", "authz_inventory") for c in json.loads((out / f"{f}.json").read_text(encoding="utf-8"))]


begin("each")
w("jv/pom.xml", "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>")
w("jv/src/main/java/a/UserController.java", '''
package a;
@RestController
@RequestMapping("/u")
@RequiredArgsConstructor
public class UserController {
    private static final String ROLE_COOKIE = "user_role";
    private final UserRepository users;
    private final OrderRepository orders;

    // bad: 쿠키의 역할
    @PostMapping("/bad/role")
    public String badRole(@CookieValue(value = ROLE_COOKIE, required = false) String r, @RequestParam Long id) {
        if ("ADMIN".equals(r)) { orders.deleteById(id); }
        return "ok";
    }
    // bad: 토큰의 역할보다 쿠키의 역할을 먼저 쓴다
    @GetMapping("/bad/override")
    public Object badOverride(@CookieValue("token") String token, @CookieValue(value = "role", required = false) String cookieRole, @RequestParam Long id) {
        Claims c = jwt.parse(token);
        String role = cookieRole != null ? cookieRole : c.getRole();
        if (role.equalsIgnoreCase("admin")) { return users.findById(id); }
        return null;
    }
    // bad: 쿠키의 번호로 사람을 찾는다
    @GetMapping("/bad/who")
    public Object badWho(@CookieValue("loginId") String loggedInUser) { return users.findByLoginId(loggedInUser); }
    // bad: 쿠키를 하나씩 훑는다
    @GetMapping("/bad/loop")
    public Object badLoop(HttpServletRequest request) {
        String uid = null;
        for (Cookie ck : request.getCookies()) {
            if (ck.getName().equals("userId")) {
                uid = ck.getValue();
            }
        }
        return users.findById(Long.valueOf(uid));
    }
    // good: 화면에 이름만 보여 준다
    @GetMapping("/good/greet")
    public String goodGreet(@CookieValue(value = "username", required = false) String username) { return "hello " + username; }
    // good: 언어
    @GetMapping("/good/lang")
    public Object goodLang(@CookieValue(value = "lang", required = false) String lang) { if ("ko".equals(lang)) { return users.findAll(); } return null; }
    // good: 서명을 확인한다
    @GetMapping("/good/signed")
    public Object goodSigned(@CookieValue("userId") String signed) {
        String uid = CookieSigner.verify(signed);
        return users.findById(Long.valueOf(uid));
    }
    // good: 저장해 둔 아이디를 칸에 채운다
    @GetMapping("/good/saved")
    public String goodSaved(@CookieValue(value = "saveLoginId", required = false) String saved, Model model) {
        if (saved != null) { model.addAttribute("loginId", saved); }
        return "login";
    }
}''')
w("ex/package.json", '{"name":"ex","dependencies":{"express":"4","cookie-parser":"1"}}')
w("ex/app.js", '''
const express = require('express');
const cookieParser = require('cookie-parser');
const db = require('./db');
const app = express();
app.use(cookieParser('s3cr3t'));
app.post('/bad/role', async (req, res) => { if (req.cookies.role === 'admin') { await db.query('delete from posts'); } res.end(); });
app.post('/bad/flag', async (req, res) => { if (req.cookies.isAdmin) { await db.query('delete from posts'); } res.end(); });
app.get('/bad/who', async (req, res) => { const { uid } = req.cookies; res.json(await db.query('select * from users where id = ?', [uid])); });
app.get('/bad/header', async (req, res) => { const role = req.headers['role']; if (role !== 'admin') return res.status(403).end(); res.json(await db.query('select * from users')); });
app.get('/good/signed', async (req, res) => { const uid = req.signedCookies.uid; res.json(await db.query('select * from users where id = ?', [uid])); });
app.get('/good/theme', async (req, res) => { if (req.cookies.theme === 'dark') { res.send('dark'); } });
app.get('/good/name', async (req, res) => { res.send('hi ' + req.cookies.username); });
app.get('/good/seen', async (req, res) => { if (req.cookies.user_tour === 'done') { res.send(''); } });
app.listen(3000);''')
w("ex/db.js", '''
const mysql = require('mysql2/promise');
const pool = mysql.createPool({});
exports.query = (sql, args) => pool.query(sql, args);''')
w("mw/package.json", '{"name":"mw","dependencies":{"express":"4","cookie-parser":"1"}}')
w("mw/app.js", '''
const express = require('express');
const db = require('./db');
const { loadUser } = require('./auth');
const app = express();
app.use(require('cookie-parser')());
app.use(loadUser);
app.get('/orders', async (req, res) => { res.json(await db.query('select * from orders where user_id = ?', [req.user.id])); });
app.post('/orders/del', async (req, res) => { await db.query('delete from orders where user_id = ?', [req.user.id]); res.end(); });
app.listen(3000);''')
w("mw/db.js", "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool({});\nexports.query = (sql, args) => pool.query(sql, args);\n")
w("mw/auth.js", '''
const db = require('./db');
exports.loadUser = async (req, res, next) => {
  const uid = req.cookies.user_id;
  if (!uid) return res.status(401).end();
  req.user = (await db.query('select * from users where id = ?', [uid]))[0];
  next();
};''')
w("py/requirements.txt", "flask\n")
w("py/app.py", '''
from flask import Flask, request, session, g
import db
app = Flask(__name__)

def current_user():
    uid = request.cookies.get("user_id")
    return db.find_user(uid)

@app.route("/bad/me")
def bad_me():
    return current_user()

@app.route("/bad/session", methods=["POST"])
def bad_session():
    session["user_id"] = request.cookies.get("member_id")
    return "ok"

@app.route("/bad/level", methods=["POST"])
def bad_level():
    if request.cookies.get("user_level") == "9":
        db.execute("delete from posts")
    return "ok"

@app.route("/good/sess")
def good_sess():
    uid = session["user_id"]
    return db.find_user(uid)

@app.route("/good/cart")
def good_cart():
    cart = request.cookies.get("cart_id")
    return db.query("select * from carts where id = %s", (cart,))
''')
w("py/db.py", '''
import pymysql
conn = pymysql.connect()
def query(sql, args=()):
    cur = conn.cursor()
    cur.execute(sql, args)
    return cur.fetchall()
def execute(sql, args=()):
    conn.cursor().execute(sql, args)
def find_user(uid):
    return query("select * from users where id = %s", (uid,))
''')
w("ph/bad_level.php", '''<?php
include 'db.php';
if ($_COOKIE['user_level'] == 'admin') {
    mysqli_query($conn, "delete from posts");
}''')
w("ph/bad_who.php", '''<?php
include 'db.php';
$uid = intval($_COOKIE['uid']);
$r = mysqli_query($conn, "select * from users where id = " . $uid);
echo json_encode(mysqli_fetch_assoc($r));''')
w("ph/good_login.php", '''<?php
$name = isset($_COOKIE['username']) ? htmlspecialchars($_COOKIE['username']) : '';
echo "<input name=id value='" . $name . "'>";''')
w("ph/good_hmac.php", '''<?php
include 'db.php';
$uid = intval($_COOKIE['uid']);
if (!hash_equals(hash_hmac('sha256', $uid, $key), $_COOKIE['sig'])) { die(); }
$r = mysqli_query($conn, "select * from users where id = " . $uid);
echo json_encode(mysqli_fetch_assoc($r));''')
w("ph/db.php", "<?php\n$conn = mysqli_connect('db', 'u', 'p', 'shop');\n$key = getenv('KEY');\n")
w("lv/composer.json", '{"require":{"laravel/framework":"10"}}')
w("lv/routes/web.php", '''<?php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\AController;
Route::get('/good/enc', [AController::class, 'enc']);''')
w("lv/app/Http/Controllers/AController.php", '''<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use App\\Models\\User;
class AController extends Controller {
    public function enc(Request $request) { $uid = $request->cookie('user_id'); return User::find($uid); }
}''')
w("go/go.mod", "module x\n\ngo 1.21\n")
w("go/main.go", '''
package main

import "github.com/gin-gonic/gin"

func badRole(c *gin.Context) {
	role, _ := c.Cookie("role")
	if role != "admin" {
		c.AbortWithStatus(403)
		return
	}
	db.Exec("delete from posts")
}

func badWho(c *gin.Context) {
	uid, _ := c.Cookie("user_id")
	row := db.QueryRow("select * from users where id = ?", uid)
	c.JSON(200, row)
}

func goodLang(c *gin.Context) {
	lang, _ := c.Cookie("lang")
	if lang == "ko" {
		c.JSON(200, nil)
	}
}

func main() {
	r := gin.Default()
	r.POST("/bad/role", badRole)
	r.GET("/bad/who", badWho)
	r.GET("/good/lang", goodLang)
	r.Run()
}''')
w("cs/a.csproj", '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>')
w("cs/AController.cs", '''
using Microsoft.AspNetCore.Mvc;
namespace A;
[ApiController]
[Route("a")]
public class AController : ControllerBase {
    private readonly ShopDb _db;
    public AController(ShopDb db) { _db = db; }
    [HttpPost("bad/role")]
    public IActionResult BadRole() {
        var role = Request.Cookies["role"];
        if (role != "admin") return Forbid();
        _db.Posts.RemoveRange(_db.Posts);
        _db.SaveChanges();
        return Ok();
    }
    [HttpGet("bad/who")]
    public IActionResult BadWho() {
        var id = Request.Cookies["userId"];
        return Ok(_db.Users.Find(int.Parse(id)));
    }
    [HttpGet("good/tz")]
    public IActionResult GoodTz() {
        var tz = Request.Cookies["tz"];
        if (tz == "KST") return Ok(_db.Posts.ToList());
        return Ok();
    }
}
public class Post { public int Id { get; set; } }
public class User { public int Id { get; set; } }
public class ShopDb : DbContext { public DbSet<Post> Posts { get; set; } public DbSet<User> Users { get; set; } }''')
w("rb/Gemfile", 'gem "rails", "7.1.2"')
w("rb/config/routes.rb", '''
Rails.application.routes.draw do
  post "/bad/role", to: "a#bad_role"
  get "/bad/who", to: "a#bad_who"
  get "/good/signed", to: "a#good_signed"
end''')
w("rb/app/controllers/a_controller.rb", '''
class AController < ApplicationController
  def bad_role
    Post.delete_all if cookies[:role] == "admin"
    head :ok
  end
  def bad_who
    @user = User.find(cookies[:user_id])
    render json: @user
  end
  def good_signed
    @user = User.find(cookies.signed[:user_id])
    render json: @user
  end
end''')

begin("named")
BOOT = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
w("j/pom.xml", BOOT)
w("j/src/main/java/a/Hdr.java", 'package a;\npublic final class Hdr {\n    public static final String USER_ID = "X-User-Id";\n    public static final String ROLE = "X-Member-Role";\n}')
w("j/src/main/java/a/IHdr.java", 'package a;\npublic interface IHdr {\n    String MEMBER = "X-Member-No";\n}')
w("j/src/main/java/a/AController.java", '''
package a;
import static a.Hdr.ROLE;
@RestController
public class AController {
    private static final String OWN = "loginId";
    private static final String ORDER_KEY = "orderNo";
    private final ARepository rows;
    AController(ARepository r) { rows = r; }
    @GetMapping("/bad/head")
    public Object h(HttpServletRequest request) { return rows.findByUserId(request.getHeader(Hdr.USER_ID)); }
    @GetMapping("/bad/iface")
    public Object i(HttpServletRequest request) { return rows.findByUserId(request.getHeader(IHdr.MEMBER)); }
    @GetMapping("/bad/anno")
    public Object n(@RequestHeader(Hdr.USER_ID) String who) { return rows.findByUserId(who); }
    @GetMapping("/bad/own")
    public Object o(@CookieValue(OWN) String c) { return rows.findByUserId(c); }
    @DeleteMapping("/bad/role")
    public void r(HttpServletRequest request) { if ("ADMIN".equals(request.getHeader(ROLE))) { rows.deleteAll(); } }
    @GetMapping("/key/map")
    public Object m(@RequestParam Map<String, String> p) { return rows.findById(p.get(ORDER_KEY)); }
}
interface ARepository extends JpaRepository<A, String> { Object findByUserId(String u); }''')
w("k/build.gradle.kts", 'plugins { id("org.springframework.boot") }\ndependencies { implementation("org.springframework.boot:spring-boot-starter-web") }')
w("k/src/main/kotlin/a/Hdr.kt", 'package a\nobject Hdr {\n    const val USER_ID = "X-User-Id"\n}\nconst val TOP_ROLE = "X-Role"')
w("k/src/main/kotlin/a/AController.kt", '''
package a
@RestController
class AController(private val rows: ARepository) {
    companion object { const val OWN = "loginId" }
    @GetMapping("/bad/head")
    fun h(request: HttpServletRequest): Any = rows.findByUserId(request.getHeader(Hdr.USER_ID))
    @GetMapping("/bad/own")
    fun o(@CookieValue(OWN) c: String): Any = rows.findByUserId(c)
    @DeleteMapping("/bad/role")
    fun r(request: HttpServletRequest) { if (request.getHeader(TOP_ROLE) == "admin") { rows.deleteAll() } }
}
interface ARepository : JpaRepository<A, String> { fun findByUserId(u: String): Any }''')
w("c/a.csproj", '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>')
w("c/AController.cs", '''
using Microsoft.AspNetCore.Mvc;
namespace A;
public static class Hdr { public const string UserId = "X-User-Id"; public static readonly string Role = "X-Role"; }
[ApiController]
public class AController : ControllerBase {
    private readonly ShopDb _db;
    public AController(ShopDb db) { _db = db; }
    [HttpGet("/bad/head")]
    public IActionResult H() { var id = Request.Headers[Hdr.UserId].ToString(); return Ok(_db.Users.Find(id)); }
    [HttpDelete("/bad/role")]
    public IActionResult R() { if (Request.Headers[Hdr.Role] != "admin") return Forbid(); _db.Users.RemoveRange(_db.Users); _db.SaveChanges(); return Ok(); }
}
public class User { public string Id { get; set; } }
public class ShopDb : DbContext { public DbSet<User> Users { get; set; } }''')
w("p/composer.json", '{"require":{"laravel/framework":"10"}}')
w("p/routes/api.php", "<?php\nuse Illuminate\\Support\\Facades\\Route;\nuse App\\Http\\Controllers\\AController;\nRoute::get('/bad/head', [AController::class, 'h']);\n")
w("p/app/Models/User.php", "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass User extends Model { protected $table = 'users'; }")
w("p/app/Support/Hdr.php", "<?php\nnamespace App\\Support;\nclass Hdr { const USER_ID = 'X-User-Id'; }")
w("p/app/Http/Controllers/AController.php", '''<?php
namespace App\\Http\\Controllers;
use Illuminate\\Http\\Request;
use App\\Models\\User;
use App\\Support\\Hdr;
class AController extends Controller {
    public function h(Request $request) { $uid = $request->header(Hdr::USER_ID); return User::find($uid); }
}''')
w("g/go.mod", "module x\n\ngo 1.21\n")
w("g/consts.go", 'package main\n\nconst HeaderUser = "X-User-Id"\n\nconst (\n\tHeaderRole = "X-Role"\n)\n')
w("g/main.go", '''
package main

import "github.com/gin-gonic/gin"

func head(c *gin.Context) {
	uid := c.GetHeader(HeaderUser)
	row := db.QueryRow("select * from users where id = ?", uid)
	c.JSON(200, row)
}

func role(c *gin.Context) {
	if c.GetHeader(HeaderRole) != "admin" {
		c.AbortWithStatus(403)
		return
	}
	db.Exec("delete from posts")
}

func main() {
	r := gin.Default()
	r.GET("/bad/head", head)
	r.DELETE("/bad/role", role)
	r.Run()
}''')
w("n/package.json", '{"name":"n","dependencies":{"express":"4"}}')
w("n/consts.js", "const USER_HEADER = 'x-user-id';\nconst H = { ROLE: 'x-role' };\nmodule.exports = { USER_HEADER, H };")
w("n/app.js", '''
const express = require('express');
const db = require('./db');
const { USER_HEADER, H } = require('./consts');
const COOKIE_NAME = 'member_id';
const app = express();
app.get('/bad/head', async (req, res) => { const id = req.headers[USER_HEADER]; res.json(await db.query('select * from users where id = ?', [id])); });
app.get('/bad/cookie', async (req, res) => { const id = req.cookies[COOKIE_NAME]; res.json(await db.query('select * from users where id = ?', [id])); });
app.delete('/bad/role', async (req, res) => { if (req.get(H.ROLE) !== 'admin') return res.sendStatus(403); await db.query('delete from users'); res.end(); });
app.listen(3000);''')
w("n/db.js", "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool({});\nexports.query = (sql, args) => pool.query(sql, args);\n")
w("y/requirements.txt", "flask\n")
w("y/consts.py", 'USER_HEADER = "X-User-Id"\n')
w("y/app.py", '''
from flask import Flask, request
from consts import USER_HEADER
import consts
import db
app = Flask(__name__)
ROLE_COOKIE = "role"

@app.route("/bad/head")
def head():
    return db.find_user(request.headers.get(USER_HEADER))

@app.route("/bad/mod")
def mod():
    return db.find_user(request.headers[consts.USER_HEADER])

@app.route("/bad/role", methods=["DELETE"])
def role():
    if request.cookies.get(ROLE_COOKIE) != "admin":
        return "no", 403
    db.query("delete from users")
    return "ok"
''')
w("y/db.py", '''
import pymysql
conn = pymysql.connect()
def query(sql, args=()):
    cur = conn.cursor()
    cur.execute(sql, args)
    return cur.fetchall()
def find_user(uid):
    return query("select * from users where id = %s", (uid,))
''')
w("r/Gemfile", 'gem "rails", "7.1.2"')
w("r/config/routes.rb", 'Rails.application.routes.draw do\n  get "/bad/head", to: "a#head"\nend')
w("r/app/controllers/a_controller.rb", '''
class AController < ApplicationController
  USER_HEADER = "X-User-Id"
  def head
    @user = User.find(request.headers[USER_HEADER])
    render json: @user
  end
end''')

begin("front")
BOOT = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
def svc(name, cls, path, hdr="X-User-Id"):
    w(f"{name}/pom.xml", BOOT)
    w(f"{name}/src/main/resources/application.yml", f"spring:\n  application:\n    name: {name}\nserver:\n  port: 8081\n")
    w(f"{name}/src/main/java/a/{cls}.java", f'''
package a;
@RestController
@RequestMapping("/{path}")
public class {cls} {{
    private final PostRepository posts;
    {cls}(PostRepository p) {{ posts = p; }}
    @GetMapping("/mine")
    public Object mine(@RequestHeader("{hdr}") Long userId) {{ return posts.findByWriterId(userId); }}
    @GetMapping("/likes")
    public Object likes(@RequestHeader("{hdr}") Long userId) {{ return posts.findByLikeUserId(userId); }}
    @DeleteMapping("/all")
    public void all(@RequestHeader("{hdr}") Long userId) {{ posts.deleteByWriterId(userId); }}
    @GetMapping("/feed")
    public Object feed(@RequestHeader("{hdr}") Long userId) {{ return posts.findByFollowerId(userId); }}
}}''')
    w(f"{name}/src/main/java/a/PostRepository.java", "package a;\npublic interface PostRepository extends JpaRepository<Post, Long> {\n    java.util.List<Post> findByWriterId(Long id);\n    java.util.List<Post> findByLikeUserId(Long id);\n    java.util.List<Post> findByFollowerId(Long id);\n    void deleteByWriterId(Long id);\n}")
    w(f"{name}/src/main/java/a/Post.java", "package a;\n@Entity\npublic class Post { @Id Long id; Long writerId; }")
svc("svc-safe", "SafeController", "safe"); svc("svc-leak", "LeakController", "leak"); svc("svc-lone", "LoneController", "lone")
w("gate/pom.xml", "<project><dependencies><dependency><groupId>org.springframework.cloud</groupId><artifactId>spring-cloud-starter-gateway</artifactId></dependency></dependencies></project>")
w("gate/src/main/resources/application.yml", '''
spring:
  application:
    name: gate
  cloud:
    gateway:
      routes:
        - id: safe
          uri: lb://svc-safe
          predicates:
            - Path=/safe/**
          filters:
            - RemoveRequestHeader=X-User-Id
            - AuthFilter
        - id: leak
          uri: lb://svc-leak
          predicates:
            - Path=/leak/**''')
w("many/package.json", '{"name":"many","dependencies":{"express":"4","cookie-parser":"1"}}')
w("many/app.js", '''
const express = require('express');
const db = require('./db');
const app = express();
app.use(require('cookie-parser')());
app.get('/a', async (req, res) => { res.json(await db.query('select * from a where user_id = ?', [req.cookies.user_id])); });
app.get('/b', async (req, res) => { res.json(await db.query('select * from b where user_id = ?', [req.cookies.user_id])); });
app.get('/c', async (req, res) => { res.json(await db.query('select * from c where user_id = ?', [req.cookies.user_id])); });
app.post('/d', async (req, res) => { await db.query('delete from d where user_id = ?', [req.cookies.user_id]); res.end(); });
app.get('/log', async (req, res) => { console.log('visit', req.headers['x-user-id']); res.end(); });
app.listen(3000);''')
w("many/db.js", "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool({});\nexports.query = (sql, args) => pool.query(sql, args);\n")
w("ngsvc/requirements.txt", "flask\n")
w("ngsvc/app.py", '''
from flask import Flask, request
import db
app = Flask(__name__)

def current_user():
    return db.find_user(request.headers.get("X-Remote-Uid"))

@app.route("/me")
def me():
    return current_user()

@app.route("/me/orders")
def orders():
    return db.query("select * from orders where user_id = %s", (current_user()["id"],))
''')
w("ngsvc/db.py", '''
import pymysql
conn = pymysql.connect()
def query(sql, args=()):
    cur = conn.cursor()
    cur.execute(sql, args)
    return cur.fetchall()
def find_user(uid):
    return query("select * from users where id = %s", (uid,))
''')

begin("common")
BOOT = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"
w("jr/pom.xml", BOOT)
w("jr/src/main/java/a/LoginUser.java", "package a;\n@Target(ElementType.PARAMETER)\n@Retention(RetentionPolicy.RUNTIME)\npublic @interface Me {}")
w("jr/src/main/java/a/MeResolver.java", '''
package a;
@Component
public class LoginMemberResolver implements HandlerMethodArgumentResolver {
    @Override public boolean supportsParameter(MethodParameter p) { return p.hasParameterAnnotation(Me.class); }
    @Override
    public Object resolveArgument(MethodParameter p, ModelAndViewContainer c, NativeWebRequest web, WebDataBinderFactory b) {
        HttpServletRequest request = web.getNativeRequest(HttpServletRequest.class);
        String id = request.getHeader("X-MEMBER-ID");
        if (id == null) throw new UnauthorizedException();
        return Long.valueOf(id);
    }
}''')
w("jr/src/main/java/a/WebConfig.java", '''
package a;
@Configuration
public class WebConfig implements WebMvcConfigurer {
    private final LoginMemberResolver r;
    WebConfig(LoginMemberResolver r) { this.r = r; }
    @Override public void addArgumentResolvers(List<HandlerMethodArgumentResolver> l) { l.add(r); }
}''')
w("jr/src/main/java/a/OrderController.java", '''
package a;
@RestController
@RequestMapping("/orders")
public class OrderController {
    private final OrderRepository orders;
    OrderController(OrderRepository o) { orders = o; }
    @GetMapping("/mine")
    public Object mine(@Me Long memberId) { return orders.findByMemberId(memberId); }
    @GetMapping("/{orderId}")
    public Object one(@Me Long memberId, @PathVariable Long orderId) { return orders.findById(orderId); }
    @GetMapping("/{orderId}/own")
    public Object own(@Me Long memberId, @PathVariable Long orderId) { return orders.findByIdAndMemberId(orderId, memberId); }
}
interface OrderRepository extends JpaRepository<Order, Long> { Object findByMemberId(Long id); Object findByIdAndMemberId(Long id, Long m); }''')
w("gm/go.mod", "module x\n\ngo 1.21\n")
w("gm/main.go", '''
package main

import "github.com/gin-gonic/gin"

func Identity() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid := c.GetHeader("X-User-Id")
		if uid == "" {
			c.AbortWithStatus(401)
			return
		}
		c.Set("userID", uid)
		c.Next()
	}
}

func mine(c *gin.Context) {
	rows := db.Query("select * from orders where user_id = ?", c.GetString("userID"))
	c.JSON(200, rows)
}

func one(c *gin.Context) {
	rows := db.Query("select * from orders where id = ? and user_id = ?", c.Param("id"), c.GetString("userID"))
	c.JSON(200, rows)
}

func main() {
	r := gin.Default()
	r.Use(Identity())
	r.GET("/orders", mine)
	r.GET("/orders/:id", one)
	r.Run()
}''')
w("ex2/package.json", '{"name":"ex2","dependencies":{"express":"4"}}')
w("ex2/app.js", '''
const express = require('express');
const db = require('./db');
const app = express();
app.use((req, res, next) => {
  const uid = req.headers['x-user-id'];
  if (!uid) return res.status(401).end();
  req.userId = uid;
  next();
});
app.get('/orders', async (req, res) => { res.json(await db.query('select * from orders where user_id = ?', [req.userId])); });
app.delete('/orders', async (req, res) => { await db.query('delete from orders where user_id = ?', [req.userId]); res.end(); });
app.listen(3000);''')
w("ex2/db.js", "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool({});\nexports.query = (sql, args) => pool.query(sql, args);\n")
w("sig_ok/package.json", '{"name":"sig","dependencies":{"express":"4"}}')
w("sig_ok/app.js", '''
const express = require('express');
const crypto = require('crypto');
const db = require('./db');
const app = express();
app.use((req, res, next) => {
  const uid = req.headers['x-user-id'];
  const want = crypto.createHmac('sha256', process.env.GW_KEY).update(uid).digest('hex');
  if (req.headers['x-gw-sign'] !== want) return res.status(401).end();
  req.userId = uid;
  next();
});
app.get('/orders', async (req, res) => { res.json(await db.query('select * from orders where user_id = ?', [req.userId])); });
app.listen(3000);''')
w("sig_ok/db.js", "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool({});\nexports.query = (sql, args) => pool.query(sql, args);\n")
w("sp2/pom.xml", BOOT)
w("sp2/src/main/java/b/HeaderAuthFilter.java", '''
package b;
@Component
public class HeaderAuthFilter extends OncePerRequestFilter {
    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws IOException, ServletException {
        String user = request.getHeader("X-Auth-User");
        String roles = request.getHeader("X-Auth-Roles");
        if (user != null) {
            var auth = new UsernamePasswordAuthenticationToken(user, null, AuthorityUtils.commaSeparatedStringToAuthorityList(roles));
            SecurityContextHolder.getContext().setAuthentication(auth);
        }
        chain.doFilter(request, response);
    }
}''')
w("sp2/src/main/java/b/AController.java", '''
package b;
@RestController
public class AController {
    private final PostRepository posts;
    AController(PostRepository p) { posts = p; }
    @GetMapping("/posts")
    public Object posts() { return posts.findAll(); }
    @DeleteMapping("/posts/{id}")
    public void drop(@PathVariable Long id) { posts.deleteById(id); }
}
interface PostRepository extends JpaRepository<Post, Long> {}''')
w("dj2/requirements.txt", "django\n")
w("dj2/shop/settings.py", 'MIDDLEWARE = ["shop.mw.GatewayUser"]\nROOT_URLCONF = "shop.urls"\n')
w("dj2/shop/mw.py", '''
class GatewayUser:
    def __init__(self, get_response):
        self.get_response = get_response
    def __call__(self, request):
        request.user_id = request.META.get("HTTP_X_USER_ID")
        return self.get_response(request)
''')
w("dj2/shop/urls.py", 'from django.urls import path\nfrom . import views\nurlpatterns = [path("orders/", views.orders), path("orders/<int:pk>/", views.one)]\n')
w("dj2/shop/views.py", '''
from django.http import JsonResponse
from .models import Order
def orders(request):
    return JsonResponse(list(Order.objects.filter(user_id=request.user_id).values()), safe=False)
def one(request, pk):
    return JsonResponse(Order.objects.filter(pk=pk, user_id=request.user_id).values()[0])
''')
w("dj2/shop/models.py", "from django.db import models\nclass Order(models.Model):\n    user_id = models.IntegerField()\n")
w("cs2/a.csproj", '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>')
w("cs2/UserMiddleware.cs", '''
namespace A;
public class UserMiddleware {
    private readonly RequestDelegate _next;
    public UserMiddleware(RequestDelegate next) { _next = next; }
    public async Task InvokeAsync(HttpContext context) {
        var uid = context.Request.Headers["X-User-Id"].ToString();
        if (string.IsNullOrEmpty(uid)) { context.Response.StatusCode = 401; return; }
        context.Items["UserId"] = uid;
        await _next(context);
    }
}''')
w("cs2/Program.cs", '''
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
var app = builder.Build();
app.UseMiddleware<A.UserMiddleware>();
app.MapControllers();
app.Run();''')
w("cs2/OrdersController.cs", '''
using Microsoft.AspNetCore.Mvc;
namespace A;
[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase {
    private readonly ShopDb _db;
    public OrdersController(ShopDb db) { _db = db; }
    [HttpGet]
    public IActionResult Mine() { var uid = (string)HttpContext.Items["UserId"]; return Ok(_db.Orders.Where(o => o.UserId == uid).ToList()); }
}
public class Order { public int Id { get; set; } public string UserId { get; set; } }
public class ShopDb : DbContext { public DbSet<Order> Orders { get; set; } }''')
w("fa/requirements.txt", "fastapi\n")
w("fa/main.py", '''
from fastapi import FastAPI, Depends, Header, HTTPException
import db
app = FastAPI()

def current_user(x_user_id: str = Header(None)):
    if not x_user_id:
        raise HTTPException(401)
    return db.find_user(x_user_id)

@app.get("/orders")
def orders(user=Depends(current_user)):
    return db.query("select * from orders where user_id = %s", (user["id"],))

@app.delete("/orders")
def drop(user=Depends(current_user)):
    db.query("delete from orders where user_id = %s", (user["id"],))
''')
w("fa/db.py", '''
import pymysql
conn = pymysql.connect()
def query(sql, args=()):
    cur = conn.cursor()
    cur.execute(sql, args)
    return cur.fetchall()
def find_user(uid):
    return query("select * from users where id = %s", (uid,))
''')

# 데코레이터가 헤더를 믿고 채워 준다
w("h/requirements.txt", "flask\n")
w("h/app.py", '''
import functools
from flask import Flask, request
import db
app = Flask(__name__)

def caller(f):
    @functools.wraps(f)
    def inner(*args, **kwargs):
        uid = request.headers.get("X-User-Id")
        return f(uid, *args, **kwargs)
    return inner

@app.route("/me/orders")
@caller
def orders(uid):
    return db.query("select * from orders where user_id = %s", (uid,))

@app.route("/me/orders/<int:no>", methods=["DELETE"])
@caller
def drop(uid, no):
    db.query("delete from orders where id = %s and user_id = %s", (no, uid))
    return "ok"
''')
w("h/db.py", "import pymysql\nconn = pymysql.connect()\ndef query(sql, args=()):\n    cur = conn.cursor()\n    cur.execute(sql, args)\n    return cur.fetchall()\n")

begin("jsp")
# 쿠키를 고르는 줄과 로그인 칸을 채우는 쿠키
w("j/pom.xml", "<project><packaging>war</packaging></project>")
w("j/src/main/webapp/fill.jsp", '''
<%
 String username = "";
 Cookie[] cookies = request.getCookies();
 if (cookies != null)
  for (Cookie c : cookies) {
    if ("username".equals(c.getName())) {
      username = c.getValue();
    }
  }
%>
<form action="login" method="post"><input name="username" value="<%=username%>"/></form>
''')
w("j/src/main/webapp/admin.jsp", '''
<%
 String privilege = "";
 Cookie[] cookies = request.getCookies();
 if (cookies != null)
  for (Cookie c : cookies) {
    if ("privilege".equals(c.getName())) {
      privilege = c.getValue();
    }
  }
 if (privilege.equalsIgnoreCase("admin")) {
   java.util.Properties p = new java.util.Properties();
   p.store(new java.io.FileOutputStream("/etc/site.conf"), null);
 }
%>
''')


# 요청에서 이름으로 읽는 줄: (언어, 줄, [(이름, 자리)])
# 쿠키를 이름으로 고르면서 값까지 함께 보는 줄 · 요청의 번호를 쿠키의 번호와 견주는 줄
begin("same")
w("jv/pom.xml", "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>")
w("jv/src/main/java/app/StaffController.java", """
package app;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;
@RestController
public class StaffController {
    private final UserRepository users;
    public StaffController(UserRepository users) { this.users = users; }
    @GetMapping("/bad/staff")
    public Object staff(HttpServletRequest request) {
        boolean isAdmin = false;
        for (Cookie c : request.getCookies()) {
            if (c.getName().equals("admin") && c.getValue().equals("1")) {
                isAdmin = true;
                break;
            }
        }
        if (isAdmin) { return users.findAll(); }
        return null;
    }
    @GetMapping("/good/theme")
    public Object theme(HttpServletRequest request) {
        String username = "";
        for (Cookie c : request.getCookies()) {
            if (c.getName().equals("username")) { username = c.getValue(); }
        }
        return "<b>" + username + "</b>" + users.count();
    }
}
""")
w("kt/build.gradle.kts", 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }')
w("kt/src/main/kotlin/app/StaffController.kt", """
package app
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*
@RestController
class StaffController(private val users: UserRepository) {
    @GetMapping("/bad/staff")
    fun staff(request: HttpServletRequest): Any? {
        for (c in request.cookies) {
            if (c.name == "admin" && c.value == "1") {
                return users.findAll()
            }
        }
        return null
    }
    @GetMapping("/good/theme")
    fun theme(request: HttpServletRequest): Any? {
        var username = ""
        for (c in request.cookies) {
            if (c.name == "username") { username = c.value }
        }
        return username + users.count()
    }
}
""")
w("ph/bad_profile.php", """
<?php
require 'db.php';
if (isset($_GET['user_id'])) {
    $id = intval($_GET['user_id']);
    if (isset($_COOKIE['user_id'])) {
        $cookie_id = intval($_COOKIE['user_id']);
        if ($id == $cookie_id) {
            $r = mysqli_query($db, "SELECT name, phone FROM users WHERE user_id = $id");
            echo json_encode(mysqli_fetch_assoc($r));
        }
    }
}
""")
w("ph/good_profile.php", """
<?php
require 'db.php';
session_start();
$id = intval($_GET['user_id']);
if ($id == $_SESSION['user_id']) {
    $r = mysqli_query($db, "SELECT name, phone FROM users WHERE user_id = $id");
    echo json_encode(mysqli_fetch_assoc($r));
}
""")


LINES = [("python", "x = request.META['HTTP_ISADMIN']", [("HTTP_ISADMIN", "header")]), ("python", "x = request.META.get('HTTP_X_ROLE', '')", [("HTTP_X_ROLE", "header")]), ("python", "ip = request.META.get('REMOTE_ADDR')", []), ("python", "x = request.headers.get('X-Role')", [("X-Role", "header")]),
 ("python", "x = self.request.headers['X-Role']", [("X-Role", "header")]), ("python", "x = request.environ.get('HTTP_X_ROLE')", [("HTTP_X_ROLE", "header")]), ("python", "p = os.environ.get('HTTP_PROXY')", []), ("python", "x = self.request.GET.get('id')", [("id", "query")]),
 ("python", "x = self.request.data['id']", [("id", "body")]), ("python", "x = self.kwargs['pk']", [("pk", "path")]), ("python", "x = self.kwargs.get('pk')", [("pk", "path")]), ("python", "x = self.get_argument('id')", [("id", "query/form")]), ("python", "x = self.get_cookie('user')", [("user", "cookie")]),
 ("python", "x = self.get_secure_cookie('user')", []), ("python", "u = self.request.user.id", []), ("python", "x = self.context['request'].data['id']", [("id", "body")]), ("python", "role = event['headers'].get('x-role')", [("x-role", "header")]),
 ("python", "role = event.get('headers', {}).get('x-role')", [("x-role", "header")]), ("python", "i = event['queryStringParameters']['id']", [("id", "query")]), ("python", "i = event['pathParameters']['id']", [("id", "path")]), ("python", "i = event['id']", []), ("python", "r = request.get_signed_cookie('role')", []),
 ("php", "$r = $_SERVER['HTTP_X_ROLE'];", [("HTTP_X_ROLE", "header")]), ("php", "$ip = $_SERVER['REMOTE_ADDR'];", []), ("php", "$r = $request->header('X-Role');", [("X-Role", "header")]), ("php", "$r = $request->getHeaderLine('X-Role');", [("X-Role", "header")]),
 ("php", "$r = $request->headers->get('X-Role');", [("X-Role", "header")]), ("php", "$r = $request->cookies->get('role');", [("role", "cookie")]), ("php", "$r = $request->query->get('id');", [("id", "query")]), ("php", "$r = $request->server('HTTP_X_ROLE');", [("HTTP_X_ROLE", "header")]),
 ("php", "$r = getallheaders()['X-Role'];", [("X-Role", "header")]), ("php", "$r = $this->input->post('order_id');", [("order_id", "form")]), ("php", "$r = $this->input->get_request_header('X-Role');", [("X-Role", "header")]), ("php", "$r = $this->input->cookie('role');", [("role", "cookie")]),
 ("php", "$r = $this->request->getPost('order_id');", [("order_id", "form")]), ("php", "$r = Yii::$app->request->get('id');", [("id", "query/form")]), ("php", "$r = $request->getQueryParams()['id'];", [("id", "query")]), ("php", "$r = $request->getParsedBody()['id'];", [("id", "body")]),
 ("php", "$r = $this->getRequest()->getParam('id');", [("id", "query/form")]), ("php", "$r = request()->input('id');", [("id", "query/form")]), ("php", "$r = $_COOKIE['role'];", [("role", "cookie")]), ("php", "$id = $_GET['id'];", [("id", "get")]), ("php", "$id = $request->id;", [("id", "query/form")]),
 ("ruby", 'r = request.headers["X-Role"]', [("X-Role", "header")]), ("ruby", 'r = request.env["HTTP_X_ROLE"]', [("HTTP_X_ROLE", "header")]), ("ruby", 'r = env["HTTP_X_ROLE"]', [("HTTP_X_ROLE", "header")]), ("ruby", 'r = env["PATH_INFO"]', []), ("ruby", 'r = request.get_header("HTTP_X_ROLE")', [("HTTP_X_ROLE", "header")]),
 ("ruby", 'r = cookies.signed[:role]', []), ("ruby", 'i = request.params[:id]', [("id", "query/form")]), ("ruby", "i = params[:order][:id]", [("id", "query/form")]),
 ("java", 'String r = request.getHeader("X-Role");', [("X-Role", "header")]), ("java", 'String r = exchange.getRequest().getHeaders().getFirst("X-Role");', [("X-Role", "header")]), ("java", 'String r = headers.getFirst("X-Role");', [("X-Role", "header")]), ("java", 'headers.set("X-Role", r);', []),
 ("java", 'String r = ServletActionContext.getRequest().getParameter("id");', [("id", "query/form")]), ("java", 'String r = exchange.getRequest().getQueryParams().getFirst("id");', [("id", "query")]), ("java", 'String r = chain.request().header("Authorization");', []), ("java", 'Object u = request.getAttribute("user");', []),
 ("java", 'Object u = request.getSession().getAttribute("user");', []), ("kotlin", 'val r = call.request.headers["X-Role"]', [("X-Role", "header")]), ("kotlin", 'val r = exchange.request.headers.getFirst("X-Role")', [("X-Role", "header")]), ("go", 'r := c.GetHeader("X-Role")', [("X-Role", "header")]),
 ("go", 'r := r.Header.Get("X-Role")', [("X-Role", "header")]), ("go", 'r := c.Get("X-Role")', []), ("go", 'r := ctx.Request().Header.Get("X-Role")', [("X-Role", "header")]), ("csharp", 'var r = Request.Headers["X-Role"];', [("X-Role", "header")]), ("csharp", 'var r = _accessor.HttpContext.Request.Headers["X-Role"];', [("X-Role", "header")]),
 ("csharp", 'var r = HttpContext.Current.Request["id"];', [("id", "query/form")]), ("csharp", 'var r = Request["id"];', [("id", "query/form")]), ("csharp", 'var r = this.Request.Query["id"];', [("id", "query")]), ("csharp", 'var p = Request.Path.Value;', []), ("csharp", 'var p = HttpContext.Session["user"];', []),
 ("csharp", 'var p = HttpContext.User.Identity.Name;', []), ("javascript", "const r = req.headers['x-role'];", [("x-role", "header")]), ("javascript", "const r = req.get('X-Role');", [("X-Role", "header")]), ("javascript", "const r = ctx.get('X-Role');", []), ("javascript", "const r = this.request.get('/users');", []),
 ("javascript", "const i = this.ctx.request.body.id;", [("id", "body")]), ("javascript", "const i = this.ctx.query.id;", [("id", "query")]), ("javascript", "const i = this.req.query.id;", [("id", "query")]), ("javascript", "const i = event.queryStringParameters.id;", [("id", "query")]), ("javascript", "const i = event.pathParameters.id;", [("id", "path")]),
 ("javascript", "const i = event.target.value;", []), ("javascript", "const r = event.request.headers.get('x-role');", [("x-role", "header")]), ("javascript", "const r = context.req.headers['x-role'];", [("x-role", "header")]), ("javascript", "const p = process.env.HTTP_PROXY;", []), ("javascript", "const u = req.session.user;", []), ("javascript", "const u = req.user.id;", [])]
NAMES = {
    "role": ["role", "userRole", "user_role", "cookieRole", "COOKIE_ROLE_LEVEL_3", "role_level4", "isAdmin", "admin", "access_level", "auth_level", "user_level", "IsAdmin", "is_staff", "userType", "X-Role", "HTTP_ISADMIN", "X-Internal-Role",
             "X-Access-Role"],
    "who": ["user_id", "userId", "uid", "LOGIN_ID", "loggedInUser", "userId_level2", "username", "adminId", "member_no", "user_name", "accountNo", "loginMember", "manager_id", "mb_id", "user", "login_user", "HTTP_X_USER_ID", "X-User-Id",
            "X-Tenant-Id", "X-Remote-Uid", "X-Auth-User", "X-Forwarded-User", "X-Auth-Request-User", "Remote-User", "X-WEBAUTH-USER", "X-MS-CLIENT-PRINCIPAL-ID", "X-Goog-Authenticated-User-Email", "X-Amzn-Oidc-Identity"],
    "": ["user_token", "session_id", "remember_me", "lang", "accessToken", "last_user_visit", "saveId", "cart_id", "theme", "userAgent", "grade", "level", "SESSION", "order_id", "email", "userTheme", "JSESSIONID", "popup_user", "client_id",
         "access_token", "refresh_token", "User-Agent", "X-Request-Id", "X-Api-Key", "Accept-Language", "X-Auth-Token", "X-Forwarded-For", "X-Real-IP", "X-Client-Version", "Authorization", "X-Requested-With", "X-Forwarded-Host"],
}
LOGGED = {True: ["app.get('/log', async (req, res) => { console.log('visit', req.headers['x-user-id']); res.end(); });", 'log.info("user {}", request.getHeader("X-User-Id"));', 'fmt.Println("u", c.GetHeader("X-User-Id"))'],
          False: ['service.find(request.getHeader("X-User-Id"));', 'login(request.headers["X-User-Id"])', 'const uid = req.headers["x-user-id"];', 'User.catalog(req.headers["x-user-id"])']}
# 함께 쓰는 코드가 읽는 자리: 저장소마다 하나 (등급, 짚은 이름)
GROUPS = {"svc-leak": ("P1", "X-User-Id"), "svc-lone": ("P2", "X-User-Id"), "ngsvc": ("P2", "X-Remote-Uid"), "many": ("P1", "user_id"), "jr": ("P2", "X-MEMBER-ID"), "gm": ("P2", "X-User-Id"), "ex2": ("P2", "x-user-id"),
          "sp2": ("P2", "X-Auth-User"), "dj2": ("P2", "X-User-Id"), "cs2": ("P2", "X-User-Id"), "fa": ("P2", "x-user-id"), "h": ("P2", "X-User-Id")}
SAYS = "값으로 누구인지 정한다", "값으로 권한을 정한다"


def main() -> int:
    from analyzer.code.claims import logged
    from analyzer.code.keys import kind
    from analyzer.code.reqread import named
    bad, n = [], 0
    for lang, line, want in LINES:
        n += 1
        if (got := named(line, lang)) != want:
            bad.append(f"읽는 줄({lang}): {line} → {got} (답 {want})")
    for want, names in NAMES.items():
        for x in names:
            n += 1
            if kind(x) != want:
                bad.append(f"이름의 뜻: {x} → {kind(x)!r} (답 {want!r})")
    for want, lines in LOGGED.items():
        for x in lines:
            n += 1
            if bool(logged(x)) != want:
                bad.append(f"기록만 하는 줄인가: {x}")
    td = tmpdir.make("ca_claims_")
    told = lambda c: [f for f in c.get("flags") or [] if any(s in f for s in SAYS)]
    for name in SETS:
        groups, seen = {}, {}
        for c in run(td, name):
            if c["cat"] != "AUTHZ" or not c.get("entry"):
                continue
            repo = c["repo"].split("/")[-1]
            if "claims" in (c.get("facts") or {}):
                groups.setdefault(repo, []).append((c["priority"], c))
            else:
                k = (repo, f"{c['entry']['method']} {c['entry']['path']}", c["file"])
                seen[k] = seen.get(k, []) + (told(c) if c["_in"] == "candidates" else [])
        if name in ("each", "named", "jsp", "same"):
            for (repo, at, file), fl in seen.items():
                if repo in {r for r, _ in map(lambda x: x.split("/", 1), SETS[name])} and repo not in groups:
                    n += 1
                    want = "bad" in at or "bad" in file or file.endswith("admin.jsp")
                    if bool(fl) != want and "/key/" not in at:
                        bad.append(f"{repo} {at}: {'짚지 못했다' if want else '짚으면 안 된다 ' + fl[0][:90]}")
        else:
            for repo in sorted({x.split("/")[0] for x in SETS[name]}):
                n += 1
                got, want = groups.get(repo, []), GROUPS.get(repo)
                if want is None and got or want and (len(got) != 1 or got[0][0] != want[0] or want[1].lower() not in (got[0][1]["title"] + " ".join(got[0][1]["flags"])).lower()):
                    bad.append(f"{repo}: {[(p, c['title'][:70]) for p, c in got]} (답 {want})")
                if want and got and want[1].lower() not in (got[0][1].get("request_template") or "").lower():
                    bad.append(f"{repo}: 보낼 요청에 {want[1]} 이 없다")
    print(f"쿠키·헤더로 신원을 정하는 자리: {n}건 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
