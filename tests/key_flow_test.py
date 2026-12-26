"""요청이 보낸 번호로 자료를 고르는 기능(IDOR): 번호가 요청 객체 안에 있거나, 로그인한 사람의 값이 같은 조건에 들어가는 경우까지

  python tests/key_flow_test.py

기능은 모두 로그인을 요구한다. FLAG 에 적은 주소만 짚어야 하고 나머지는 짚으면 안 된다.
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


begin("key")
POM = "<project><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId><version>3.2.0</version></dependency><dependency><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n"
SEC = """package s;
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    public SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).oauth2ResourceServer(o -> o.jwt());
        return http.build();
    }
}
"""
F = {
"jm/pom.xml": POM,
"jm/src/main/java/s/SecurityConfig.java": SEC,
"jm/src/main/java/s/OrderReq.java": """package s;
@Getter @Setter
public class OrderReq {
    private Long orderNo;
    private Long memberNo;
    private String memo;
    private String statusCode;
    private int pageNo;
}
""",
"jm/src/main/java/s/OrderController.java": """package s;
@RestController
@RequestMapping("/order")
@RequiredArgsConstructor
public class OrderController {
    private final OrderService orderService;
    private final OrderMapper orderMapper;

    @PostMapping("/cancel")
    public void cancel(@RequestBody OrderReq req) { orderService.cancel(req); }

    @PostMapping("/memo")
    public void memo(@RequestBody OrderReq req) { orderMapper.updateMemo(req); }

    @PostMapping("/mine")
    public void mine(@RequestBody OrderReq req, @AuthenticationPrincipal LoginUser user) {
        req.setMemberNo(user.getNo());
        orderMapper.updateMine(req);
    }

    @PostMapping("/map")
    public Map<String, Object> map(@RequestBody Map<String, Object> param) { return orderMapper.selectOne(param); }

    @PostMapping("/list")
    public List<OrderReq> list(@RequestBody OrderReq req) { return orderMapper.selectByStatus(req); }

    @PostMapping("/add")
    public void add(@RequestBody OrderReq req) { orderMapper.insert(req); }

    @PostMapping("/local")
    public void local(@RequestBody OrderReq req) {
        Long no = req.getOrderNo();
        orderService.drop(no);
    }

    @PostMapping("/theirs")
    public List<OrderReq> theirs(@RequestBody OrderReq req) { return orderMapper.selectOwn(req); }
}
""",
"jm/src/main/java/s/OrderService.java": """package s;
@Service
@RequiredArgsConstructor
public class OrderService {
    private final OrderMapper orderMapper;
    public void cancel(OrderReq r) { orderMapper.cancel(r.getOrderNo()); }
    public void drop(Long orderNo) { orderMapper.cancel(orderNo); }
}
""",
"jm/src/main/java/s/OrderMapper.java": """package s;
@Mapper
public interface OrderMapper {
    void cancel(@Param("orderNo") Long orderNo);
    void updateMemo(OrderReq req);
    void updateMine(OrderReq req);
    Map<String, Object> selectOne(Map<String, Object> param);
    List<OrderReq> selectByStatus(OrderReq req);
    List<OrderReq> selectOwn(OrderReq req);
    void insert(OrderReq req);
}
""",
"jm/src/main/resources/mapper/OrderMapper.xml": """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="s.OrderMapper">
  <update id="cancel">UPDATE orders SET status = 'C' WHERE order_no = #{orderNo}</update>
  <update id="updateMemo">UPDATE orders SET memo = #{memo} WHERE order_no = #{orderNo}</update>
  <update id="updateMine">UPDATE orders SET memo = #{memo} WHERE order_no = #{orderNo} AND member_no = #{memberNo}</update>
  <select id="selectOne" resultType="map">SELECT * FROM orders <where><if test="orderNo != null">AND order_no = #{orderNo}</if></where></select>
  <select id="selectByStatus" resultType="s.OrderReq">SELECT * FROM orders WHERE status = #{statusCode} LIMIT 20 OFFSET #{pageNo}</select>
  <select id="selectOwn" resultType="s.OrderReq">SELECT * FROM orders WHERE member_no = #{memberNo}</select>
  <insert id="insert">INSERT INTO orders (order_no, memo) VALUES (#{orderNo}, #{memo})</insert>
</mapper>
""",
"jp/pom.xml": POM,
"jp/src/main/java/s/SecurityConfig.java": SEC,
"jp/src/main/java/s/DocController.java": """package s;
@RestController
@RequestMapping("/doc")
public class DocController {
    private final DocService docService;
    private final DocRepository docs;
    DocController(DocService d, DocRepository r) { docService = d; docs = r; }

    @PostMapping("/rename")
    public Doc rename(@RequestBody RenameReq req) { return docService.rename(req); }

    @PostMapping("/copy")
    public Doc copy(@RequestBody RenameReq req) { return docs.save(new Doc(req.docId(), req.title())); }

    @PostMapping("/own")
    public Doc own(@RequestBody RenameReq req, Principal principal) { return docs.findByIdAndOwner(req.docId(), principal.getName()).orElseThrow(); }

    @PostMapping("/drop")
    public void drop(@RequestBody RenameReq req) { docs.deleteById(req.docId()); }
}
record RenameReq(Long docId, String title, Long folderId) {}
""",
"jp/src/main/java/s/DocService.java": """package s;
@Service
public class DocService {
    private final DocRepository docs;
    DocService(DocRepository r) { docs = r; }
    public Doc rename(RenameReq cmd) {
        Doc d = docs.findById(cmd.docId()).orElseThrow();
        d.setTitle(cmd.title());
        return docs.save(d);
    }
}
interface DocRepository extends JpaRepository<Doc, Long> { Optional<Doc> findByIdAndOwner(Long id, String owner); }
""",
"nj/package.json": '{"name": "shop", "dependencies": {"express": "4.18.2", "jsonwebtoken": "9.0.2"}}\n',
"nj/app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const orders = require('./orders');
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization.slice(7), process.env.KEY); next(); } catch (e) { res.sendStatus(401); }
});
app.post('/order/cancel', async (req, res) => { const body = req.body; await orders.cancel(body); res.end(); });
app.post('/order/memo', async (req, res) => { const { orderId, memo } = req.body; await orders.memo(orderId, memo); res.end(); });
app.post('/order/mine', async (req, res) => { await orders.mine(req.body.orderId, req.user.id); res.end(); });
app.post('/order/alias', async (req, res) => { const data = req.body; await orders.memo(data.orderId, data.memo); res.end(); });
app.post('/order/add', async (req, res) => { const data = req.body; await orders.add(data); res.end(); });
app.listen(3000);
""",
"nj/orders.js": """const db = require('./db');
exports.cancel = async (order) => db.query('update orders set status = ? where id = ?', ['C', order.orderId]);
exports.memo = async (id, memo) => db.query('update orders set memo = ? where id = ?', [memo, id]);
exports.mine = async (id, member) => db.query('update orders set status = ? where id = ? and member_id = ?', ['C', id, member]);
exports.add = async (order) => db.query('insert into orders (product_id, memo) values (?, ?)', [order.productId, order.memo]);
""",
"nj/db.js": "const mysql = require('mysql2/promise');\nconst pool = mysql.createPool({});\nexports.query = (s, a) => pool.query(s, a);\n",
"py/requirements.txt": "fastapi==0.110.0\npydantic==2.6.0\n",
"py/main.py": """from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from auth import current_user
from db import get_db, Order

app = FastAPI(dependencies=[Depends(current_user)])

class OrderIn(BaseModel):
    order_id: int
    memo: str

@app.post("/order/memo")
def memo(body: OrderIn, db: Session = Depends(get_db)):
    order = db.query(Order).filter(Order.id == body.order_id).first()
    order.memo = body.memo
    db.commit()

@app.post("/order/get")
def one(body: OrderIn, db: Session = Depends(get_db)):
    return db.get(Order, body.order_id)

@app.post("/order/mine")
def mine(body: OrderIn, db: Session = Depends(get_db), user=Depends(current_user)):
    return db.query(Order).filter(Order.id == body.order_id, Order.user_id == user.id).first()
""",
"py/auth.py": """import jwt
from fastapi import Header, HTTPException

def current_user(authorization: str = Header(None)):
    try:
        return jwt.decode((authorization or "")[7:], KEY, algorithms=["HS256"])
    except Exception:
        raise HTTPException(401)
""",
"py/db.py": "from sqlalchemy.orm import declarative_base\nBase = declarative_base()\nclass Order(Base):\n    __tablename__ = 'orders'\n",
"fl/requirements.txt": "flask==3.0.0\npyjwt==2.8.0\n",
"fl/app.py": """import sqlite3
import jwt
from flask import Flask, request, jsonify, abort, g
app = Flask(__name__)

def run(sql, args=()):
    return sqlite3.connect("a.db").execute(sql, args).fetchall()

@app.before_request
def login():
    try:
        g.user = jwt.decode(request.headers["Authorization"][7:], app.config["KEY"], algorithms=["HS256"])
    except Exception:
        abort(401)

@app.post("/order/memo")
def memo():
    data = request.get_json()
    run("update orders set memo = ? where id = ?", (data["memo"], data["order_id"]))
    return ""

@app.post("/order/get")
def one():
    data = request.json
    order_id = data.get("order_id")
    return jsonify(run("select * from orders where id = ?", (order_id,)))

@app.post("/order/mine")
def mine():
    data = request.json
    return jsonify(run("select * from orders where id = ? and user_id = ?", (data["order_id"], g.user["id"])))
""",
"go/go.mod": "module shop\ngo 1.21\nrequire github.com/gin-gonic/gin v1.9.1\n",
"go/main.go": """package main

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

var db *sql.DB

type OrderReq struct {
	OrderID int64  `json:"order_id"`
	Memo    string `json:"memo"`
}

func auth(c *gin.Context) {
	tok, err := jwt.Parse(c.GetHeader("Authorization"), keyOf)
	if err != nil || !tok.Valid {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	c.Set("userID", tok.Claims.(jwt.MapClaims)["sub"])
	c.Next()
}

func memo(c *gin.Context) {
	var req OrderReq
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	updateMemo(req)
}

func updateMemo(o OrderReq) {
	db.Exec("update orders set memo = ? where id = ?", o.Memo, o.OrderID)
}

func one(c *gin.Context) {
	id := c.Query("order_id")
	c.JSON(200, db.QueryRow("select * from orders where id = ?", id))
}

func mine(c *gin.Context) {
	c.JSON(200, db.QueryRow("select * from orders where id = ? and user_id = ?", c.Query("order_id"), c.GetInt64("userID")))
}

func keyOf(t *jwt.Token) (interface{}, error) { return []byte("k"), nil }

func main() {
	r := gin.Default()
	r.Use(auth)
	r.POST("/order/memo", memo)
	r.GET("/order/one", one)
	r.GET("/order/mine", mine)
	r.Run()
}
""",
"cs/shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
"cs/OrderController.cs": """using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
namespace Shop;
[ApiController]
[Authorize]
[Route("api/orders")]
public class OrderController : ControllerBase {
    private readonly ShopDb _db;
    private readonly IDbConnection _conn;
    public OrderController(ShopDb db, IDbConnection conn) { _db = db; _conn = conn; }

    [HttpGet("one")]
    public IActionResult One(int orderId) {
        return Ok(_db.Orders.Find(orderId));
    }
    [HttpPut("memo")]
    public IActionResult Memo(OrderReq req) {
        var o = _db.Orders.FirstOrDefault(x => x.Id == req.OrderId);
        o.Memo = req.Memo;
        _db.SaveChanges();
        return Ok();
    }
    [HttpPut("dapper")]
    public IActionResult Dapper(OrderReq req) {
        _conn.Execute("update orders set memo = @Memo where id = @OrderId", req);
        return Ok();
    }
    [HttpPut("mine")]
    public IActionResult Mine(OrderReq req) {
        var me = int.Parse(User.FindFirstValue(ClaimTypes.NameIdentifier));
        var o = _db.Orders.FirstOrDefault(x => x.Id == req.OrderId && x.UserId == me);
        o.Memo = req.Memo;
        _db.SaveChanges();
        return Ok();
    }
}
public class OrderReq { public int OrderId { get; set; } public string Memo { get; set; } }
public class Order { public int Id { get; set; } public int UserId { get; set; } public string Memo { get; set; } }
public class ShopDb : DbContext { public DbSet<Order> Orders { get; set; } }
""",
"rb/Gemfile": 'gem "rails", "7.1.2"\ngem "devise"\n',
"rb/config/routes.rb": """Rails.application.routes.draw do
  get "/order", to: "orders#one"
  post "/order/memo", to: "orders#memo"
  post "/order/mine", to: "orders#mine"
end
""",
"rb/app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :authenticate_user!

  def one
    render json: Order.find(params[:order_id])
  end

  def memo
    order = Order.find(order_params[:id])
    order.update(memo: order_params[:memo])
    render json: order
  end

  def mine
    render json: current_user.orders.find(params[:order_id])
  end

  private

  def order_params
    params.require(:order).permit(:id, :memo)
  end
end
""",
"rb/app/models/order.rb": "class Order < ApplicationRecord\n  belongs_to :user\nend\n",
"kt/build.gradle.kts": 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web:3.2.0"); implementation("org.springframework.boot:spring-boot-starter-security") }\n',
"kt/src/main/kotlin/shop/SecurityConfig.kt": """package shop
@Configuration
@EnableWebSecurity
class SecurityConfig {
    @Bean
    fun chain(http: HttpSecurity): SecurityFilterChain {
        http { authorizeHttpRequests { authorize(anyRequest, authenticated) } }
        return http.build()
    }
}
""",
"kt/src/main/kotlin/shop/OrderController.kt": """package shop

@RestController
@RequestMapping("/orders")
class OrderController(private val orders: OrderRepository, private val service: OrderService) {
    @PutMapping("/memo")
    fun memo(@RequestBody req: OrderReq) {
        val o = orders.findById(req.orderId).get()
        o.memo = req.memo
        orders.save(o)
    }

    @PutMapping("/cancel")
    fun cancel(@RequestBody req: OrderReq) = service.cancel(req)

    @GetMapping("/raw")
    fun raw(request: HttpServletRequest): Order {
        val id = request.getParameter("orderId").toLong()
        return orders.findById(id).get()
    }

    @PutMapping("/mine")
    fun mine(@RequestBody req: OrderReq, principal: Principal): Order = orders.findByIdAndOwner(req.orderId, principal.name)
}
data class OrderReq(val orderId: Long, val memo: String)
interface OrderRepository : JpaRepository<Order, Long>
@Service
class OrderService(private val orders: OrderRepository) {
    fun cancel(cmd: OrderReq) { orders.deleteById(cmd.orderId) }
}
""",
"ph/composer.json": '{"require": {"laravel/framework": "^11.0"}}\n',
"ph/routes/api.php": """<?php
use Illuminate\\Support\\Facades\\Route;
use App\\Http\\Controllers\\OrderController;
Route::middleware('auth:sanctum')->group(function () {
    Route::post('/order/memo', [OrderController::class, 'memo']);
    Route::post('/order/raw', [OrderController::class, 'raw']);
    Route::post('/order/mine', [OrderController::class, 'mine']);
});
""",
"ph/app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Order;
use Illuminate\\Http\\Request;
class OrderController extends Controller
{
    public function memo(Request $request)
    {
        $data = $request->validate(['order_id' => 'required|integer', 'memo' => 'string']);
        $order = Order::findOrFail($data['order_id']);
        $order->update(['memo' => $data['memo']]);
    }
    public function raw(Request $request)
    {
        return Order::findOrFail($request->order_id);
    }
    public function mine(Request $request)
    {
        return $request->user()->orders()->findOrFail($request->input('order_id'));
    }
}
""",
"ph/app/Models/Order.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass Order extends Model { protected $fillable = ['memo']; }\n",
}
NOW.update(F)

begin("key2")
SEC = """package a;
@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception { return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).build(); }
}"""
w("jk/src/main/java/a/SecurityConfig.java", SEC)
w("jk/src/main/java/a/CouponController.java", '''
package a;
@RestController
@RequestMapping("/coupon")
@RequiredArgsConstructor
public class CouponController {
    private final CouponService couponService;
    private final CouponDao couponDao;

    // 취약: 남의 쿠폰 번호를 넣어도 쓰인다
    @PostMapping("/use")
    public void use(@RequestBody CouponUseReq req, @LoginUser SessionUser user) {
        log.info("use {}", user.getMemberNo());
        couponService.use(req);
    }

    // 취약: 등록자만 남기고 조건에는 없다
    @PostMapping("/edit")
    public void edit(@RequestBody CouponUseReq req, @LoginUser SessionUser user) {
        req.setUpdUser(user.getMemberNo());
        couponDao.edit(req);
    }

    // 안전: 로그인한 사람의 번호로 덮어쓴다
    @PostMapping("/mine")
    public void mine(@RequestBody CouponUseReq req, @LoginUser SessionUser user) {
        req.setMemberNo(user.getMemberNo());
        couponService.useMine(req);
    }

    // 안전: 인자로 함께 넘긴다
    @PostMapping("/own")
    public void own(@RequestBody CouponUseReq req, @LoginUser SessionUser user) {
        couponService.useOwn(req.getCouponNo(), user.getMemberNo());
    }

    // 안전: 찾은 뒤 주인을 견준다
    @PostMapping("/check")
    public void check(@RequestBody CouponUseReq req, @LoginUser SessionUser user) {
        Coupon c = couponDao.selectCoupon(req.getCouponNo());
        if (!c.getMemberNo().equals(user.getMemberNo())) { throw new AccessDeniedException("no"); }
        couponDao.use(req.getCouponNo());
    }

    // 번호가 아니다: 쪽 번호와 분류
    @PostMapping("/list")
    public List<Coupon> list(@RequestBody CouponSearch search) { return couponDao.selectList(search); }

    // 취약: Map 으로 받는다
    @PostMapping("/cancel")
    public void cancel(@RequestParam Map<String, Object> params) {
        Map<String, Object> p = new HashMap<>();
        p.put("couponNo", params.get("couponNo"));
        couponDao.cancel(p);
    }

    // 안전: Map 에 로그인 값을 넣는다
    @PostMapping("/cancelMine")
    public void cancelMine(@RequestParam Map<String, Object> params, HttpSession session) {
        params.put("memberNo", session.getAttribute("memberNo"));
        couponDao.cancelMine(params);
    }
}''')
w("jk/src/main/java/a/CouponUseReq.java", '''
package a;
@Data
public class CouponUseReq { private Long couponNo; private Long memberNo; private Long updUser; private String memo; }''')
w("jk/src/main/java/a/CouponSearch.java", '''
package a;
@Data
public class CouponSearch { private int pageNo; private String typeCode; private String keyword; }''')
w("jk/src/main/java/a/CouponService.java", '''
package a;
@Service
@RequiredArgsConstructor
public class CouponService {
    private final CouponDao couponDao;
    @Transactional
    public void use(CouponUseReq req) {
        CouponUseReq param = CouponUseReq.builder().couponNo(req.getCouponNo()).memo(req.getMemo()).build();
        couponDao.use(param.getCouponNo());
    }
    public void useMine(CouponUseReq req) { couponDao.useMine(req); }
    public void useOwn(Long couponNo, Long memberNo) {
        CouponUseReq r = new CouponUseReq();
        r.setCouponNo(couponNo);
        r.setMemberNo(memberNo);
        couponDao.useMine(r);
    }
}''')
w("jk/src/main/java/a/CouponDao.java", '''
package a;
@Repository
public class CouponDao extends EgovAbstractMapper {
    public Coupon selectCoupon(Long no) { return selectOne("coupon.selectCoupon", no); }
    public void use(Long no) { update("coupon.use", no); }
    public void edit(CouponUseReq req) { update("coupon.edit", req); }
    public void useMine(CouponUseReq req) { update("coupon.useMine", req); }
    public void cancel(Map<String, Object> p) { update("coupon.cancel", p); }
    public void cancelMine(Map<String, Object> p) { update("coupon.cancelMine", p); }
    public List<Coupon> selectList(CouponSearch s) { return selectList("coupon.selectList", s); }
}''')
w("jk/src/main/resources/sql/coupon.xml", '''
<?xml version="1.0" encoding="UTF-8"?>
<mapper namespace="coupon">
  <select id="selectCoupon" resultType="Coupon">SELECT * FROM TB_COUPON WHERE COUPON_NO = #{no}</select>
  <update id="use">UPDATE TB_COUPON SET USE_YN = 'Y' WHERE COUPON_NO = #{no}</update>
  <update id="edit">UPDATE TB_COUPON SET MEMO = #{memo}, UPD_USER = #{updUser} WHERE COUPON_NO = #{couponNo}</update>
  <update id="useMine">
    UPDATE TB_COUPON SET USE_YN = 'Y'
    <where> COUPON_NO = #{couponNo} AND MEMBER_NO = #{memberNo} </where>
  </update>
  <update id="cancel">UPDATE TB_COUPON SET USE_YN = 'N' WHERE COUPON_NO = #{couponNo}</update>
  <update id="cancelMine">UPDATE TB_COUPON SET USE_YN = 'N' WHERE COUPON_NO = #{couponNo} AND MEMBER_NO = #{memberNo}</update>
  <select id="selectList" resultType="Coupon">SELECT * FROM TB_COUPON WHERE TYPE_CODE = #{typeCode} LIMIT #{pageNo}, 10</select>
</mapper>''')
# ---- JPA
w("jq/src/main/java/a/SecurityConfig.java", SEC)
w("jq/src/main/java/a/PostController.java", '''
package a;
@RestController
@RequestMapping("/post")
@RequiredArgsConstructor
public class PostController {
    private final PostRepository posts;
    private final PostService service;
    // 취약
    @PutMapping
    public void edit(@RequestBody PostEdit dto) {
        Post post = posts.findById(dto.id()).orElseThrow();
        post.setTitle(dto.title());
    }
    // 안전: 조건에 주인
    @PutMapping("/mine")
    public void mine(@RequestBody PostEdit dto, Principal principal) {
        Post post = posts.findByIdAndWriter(dto.id(), principal.getName()).orElseThrow();
        post.setTitle(dto.title());
    }
    // 안전: 서비스에서 주인을 견준다
    @PutMapping("/checked")
    public void checked(@RequestBody PostEdit dto, @AuthenticationPrincipal User user) { service.edit(dto, user); }
    // 새로 만드는 것: 번호로 고르지 않는다
    @PostMapping
    public void write(@RequestBody PostEdit dto) { posts.save(dto.toEntity()); }
    // 취약: QueryDSL
    @DeleteMapping("/dsl")
    public void dsl(@RequestBody PostEdit dto) { queryFactory.delete(post).where(post.id.eq(dto.id())).execute(); }
}''')
w("jq/src/main/java/a/PostEdit.java", '''
package a;
public record PostEdit(Long id, String title) { Post toEntity() { return new Post(title); } }''')
w("jq/src/main/java/a/Post.java", '''
package a;
@Entity
public class Post { @Id private Long id; private String writer; private String title; }''')
w("jq/src/main/java/a/PostRepository.java", '''
package a;
public interface PostRepository extends JpaRepository<Post, Long> { Optional<Post> findByIdAndWriter(Long id, String writer); }''')
w("jq/src/main/java/a/PostService.java", '''
package a;
@Service
@RequiredArgsConstructor
public class PostService {
    private final PostRepository posts;
    public void edit(PostEdit dto, User user) {
        Post post = posts.findById(dto.id()).orElseThrow();
        if (!post.getWriter().equals(user.getUsername())) throw new AccessDeniedException("no");
        post.setTitle(dto.title());
    }
}''')
# ---- Nest + TypeORM / Prisma
w("nt/package.json", '{"name":"nt","dependencies":{"@nestjs/common":"10","typeorm":"0.3"}}')
w("nt/src/order.controller.ts", '''
import { Controller, Post, Body, UseGuards, Req } from '@nestjs/common';
import { JwtAuthGuard } from './jwt.guard';
import { OrderService } from './order.service';
import { OrderDto } from './order.dto';
@Controller('order')
@UseGuards(JwtAuthGuard)
export class OrderController {
  constructor(private readonly orders: OrderService) {}
  @Post('cancel')
  cancel(@Body() dto: OrderDto) { return this.orders.cancel(dto); }
  @Post('mine')
  mine(@Body() dto: OrderDto, @Req() req) { return this.orders.mine(dto, req.user.id); }
  @Post('spread')
  spread(@Body() dto: OrderDto, @Req() req) { return this.orders.spread({ ...dto, userId: req.user.id }); }
  @Post('look')
  look(@Body() dto: OrderDto, @Req() req) { return this.orders.look({ orderId: dto.orderId, userId: req.user.id }); }
  @Post('prisma')
  prisma(@Body() dto: OrderDto) { return this.orders.viaPrisma(dto); }
  @Post('add')
  add(@Body() dto: OrderDto) { return this.orders.add(dto); }
}''')
w("nt/src/jwt.guard.ts", '''
import { Injectable } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {}''')
w("nt/src/order.dto.ts", '''
export class OrderDto { orderId: number; memo: string; }''')
w("nt/src/order.service.ts", '''
import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Order } from './order.entity';
@Injectable()
export class OrderService {
  constructor(@InjectRepository(Order) private readonly repo: Repository<Order>, private readonly prisma: PrismaService) {}
  async cancel(dto) {
    const order = await this.repo.findOne({ where: { id: dto.orderId } });
    order.status = 'CANCELED';
    return this.repo.save(order);
  }
  async mine(dto, userId) {
    const order = await this.repo.findOne({ where: { id: dto.orderId, userId } });
    return this.repo.save(order);
  }
  async spread(args) {
    return this.repo.update({ id: args.orderId, userId: args.userId }, { memo: args.memo });
  }
  async look(args) {
    return this.repo.findOne({ where: { id: args.orderId, userId: args.userId } });
  }
  async viaPrisma(dto) {
    return this.prisma.order.update({ where: { id: dto.orderId }, data: { memo: dto.memo } });
  }
  async add(dto) { return this.repo.save(this.repo.create(dto)); }
}''')
w("nt/src/order.entity.ts", '''
import { Entity, Column, PrimaryGeneratedColumn } from 'typeorm';
@Entity()
export class Order { @PrimaryGeneratedColumn() id: number; @Column() userId: number; @Column() memo: string; @Column() status: string; }''')
# ---- Next.js + Supabase / Drizzle
w("nx/package.json", '{"name":"nx","dependencies":{"next":"14","@supabase/supabase-js":"2"}}')
w("nx/app/api/doc/route.ts", '''
import { getServerSession } from 'next-auth';
import { createClient } from '@/lib/supabase';
export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) return Response.json({}, { status: 401 });
  const { docId, title } = await req.json();
  const supabase = createClient();
  await supabase.from('docs').update({ title }).eq('id', docId);
  return Response.json({ ok: true });
}''')
w("nx/app/api/mydoc/route.ts", '''
import { getServerSession } from 'next-auth';
import { createClient } from '@/lib/supabase';
export async function POST(req: Request) {
  const session = await getServerSession();
  if (!session) return Response.json({}, { status: 401 });
  const { docId, title } = await req.json();
  const supabase = createClient();
  await supabase.from('docs').update({ title }).eq('id', docId).eq('user_id', session.user.id);
  return Response.json({ ok: true });
}''')
# ---- Go gorm
w("gg/go.mod", "module gg\n\ngo 1.21\n")
w("gg/main.go", '''
package main

import (
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type EditReq struct {
	PostID uint   `json:"post_id"`
	Title  string `json:"title"`
}

var db *gorm.DB

func auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid := parse(c.GetHeader("Authorization"))
		if uid == 0 {
			c.AbortWithStatus(401)
			return
		}
		c.Set("userID", uid)
		c.Next()
	}
}

func edit(c *gin.Context) {
	var req EditReq
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, nil)
		return
	}
	db.Model(&Post{}).Where("id = ?", req.PostID).Update("title", req.Title)
}

func mine(c *gin.Context) {
	var req EditReq
	c.ShouldBindJSON(&req)
	uid := c.GetUint("userID")
	db.Model(&Post{}).Where("id = ? AND user_id = ?", req.PostID, uid).Update("title", req.Title)
}

func checked(c *gin.Context) {
	var req EditReq
	c.ShouldBindJSON(&req)
	uid := c.GetUint("userID")
	var post Post
	db.First(&post, req.PostID)
	if post.UserID != uid {
		c.AbortWithStatus(403)
		return
	}
	db.Save(&post)
}

func main() {
	r := gin.Default()
	r.Use(auth())
	r.PUT("/post", edit)
	r.PUT("/post/mine", mine)
	r.PUT("/post/checked", checked)
	r.Run()
}''')
# ---- Django REST
w("dj/requirements.txt", "django\ndjangorestframework\n")
w("dj/shop/settings.py", "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\nROOT_URLCONF = 'shop.urls'\nINSTALLED_APPS = ['rest_framework', 'shop']\n")
w("dj/shop/urls.py", '''
from django.urls import path
from . import views
urlpatterns = [path('order/cancel', views.Cancel.as_view()), path('order/mine', views.Mine.as_view()), path('order/ser', views.Ser.as_view())]''')
w("dj/shop/models.py", '''
from django.db import models
class Order(models.Model):
    user = models.ForeignKey('auth.User', on_delete=models.CASCADE)
    memo = models.TextField()''')
w("dj/shop/views.py", '''
from rest_framework.views import APIView
from rest_framework.response import Response
from .models import Order
from .serializers import OrderSer
class Cancel(APIView):
    def post(self, request):
        order = Order.objects.get(id=request.data["order_id"])
        order.delete()
        return Response()
class Mine(APIView):
    def post(self, request):
        order = Order.objects.get(id=request.data["order_id"], user=request.user)
        order.delete()
        return Response()
class Ser(APIView):
    def post(self, request):
        s = OrderSer(data=request.data)
        s.is_valid(raise_exception=True)
        Order.objects.filter(pk=s.validated_data["order_id"]).update(memo=s.validated_data["memo"])
        return Response()''')
w("dj/shop/serializers.py", '''
from rest_framework import serializers
class OrderSer(serializers.Serializer):
    order_id = serializers.IntegerField()
    memo = serializers.CharField()''')

begin("gate")
# 관리자만 통과하는 검사 (이름으로 · 본문으로) 와 로그인만 보는 검사
w("n/package.json", '{"name":"n","dependencies":{"express":"4","jsonwebtoken":"9"}}')
w("n/gates.js", '''
const jwt = require('jsonwebtoken');
const { User } = require('./models');
function read(req, res) {
  try { return jwt.verify((req.headers.authorization || '').split(' ')[1], process.env.KEY); } catch (e) { return null; }
}
exports.login = (req, res, next) => {
  const t = read(req, res);
  if (!t) return res.status(401).end();
  req.user = t;
  next();
};
exports.verifyAdminToken = (req, res, next) => {
  const t = read(req, res);
  if (!t || !t.admin) return res.status(403).end();
  req.user = t;
  next();
};
exports.office = async (req, res, next) => {
  const t = read(req, res);
  if (!t) return res.status(401).end();
  const u = await User.findOne({ where: { id: t.id } });
  if (!u.is_admin) {
    return res.status(403).end();
  }
  next();
};
exports.anyone = (req, res, next) => {
  const t = read(req, res);
  if (!t) return res.status(401).end();
  if (!['user', 'admin'].includes(t.role)) return res.status(403).end();
  req.user = t;
  next();
};''')
w("n/models.js", "const { Sequelize, DataTypes } = require('sequelize');\nconst db = new Sequelize('x');\nexports.Post = db.define('post', { title: DataTypes.STRING, userId: DataTypes.INTEGER });\nexports.User = db.define('user', { is_admin: DataTypes.BOOLEAN });")
w("n/app.js", '''
const express = require('express');
const { Post } = require('./models');
const { login, verifyAdminToken, office, anyone } = require('./gates');
const app = express();
app.use(express.json());
app.post('/ok/byname', verifyAdminToken, async (req, res) => { await Post.update({ title: 'x' }, { where: { id: req.body.id } }); res.end(); });
app.post('/ok/bybody', office, async (req, res) => { await Post.update({ title: 'x' }, { where: { id: req.body.id } }); res.end(); });
app.post('/bad/anyone', anyone, async (req, res) => { await Post.update({ title: 'x' }, { where: { id: req.body.id } }); res.end(); });
app.post('/bad/member', login, async (req, res) => { await Post.update({ title: 'x' }, { where: { id: req.body.id } }); res.end(); });
app.listen(3000);''')
# 데코레이터가 채워 주는 user
w("f/requirements.txt", "flask\nflask-sqlalchemy\npyjwt\n")
w("f/gate.py", '''
import functools
import jwt
from flask import request, jsonify
from models import User

def with_user(f):
    @functools.wraps(f)
    def inner(*args, **kwargs):
        try:
            data = jwt.decode(request.headers["Authorization"], KEY, algorithms=["HS256"])
        except Exception:
            return jsonify(error="login"), 401
        kwargs["user"] = User.query.get(data["sub"])
        return f(*args, **kwargs)
    return inner
''')
w("f/models.py", '''
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
''')
w("f/app.py", '''
from flask import Flask, jsonify
from gate import with_user
from models import Order, db
app = Flask(__name__)

@app.route("/ok/orders/<int:oid>")
@with_user
def mine(oid, user):
    return jsonify(Order.query.filter_by(id=oid, user_id=user.id).first())

@app.route("/bad/orders/<int:oid>")
@with_user
def theirs(oid, user):
    return jsonify(Order.query.filter_by(id=oid).first())

@app.route("/bad/orders/<int:oid>", methods=["DELETE"])
@with_user
def gone(oid, user=None):
    order = Order.query.get(oid)
    db.session.delete(order)
    db.session.commit()
    return "ok"

@app.route("/ok/after/<int:oid>")
@with_user
def after(oid, user):
    order = Order.query.get(oid)
    if order.user_id != user.id:
        return "no", 403
    return jsonify(order)
''')


FLAG = {
    "fl": ["POST /order/memo", "POST /order/get"],
    "jm": ["POST /order/cancel", "POST /order/memo", "POST /order/map", "POST /order/local", "POST /order/theirs"],
    "jp": ["POST /doc/rename", "POST /doc/drop"],
    "kt": ["PUT /orders/memo", "PUT /orders/cancel", "GET /orders/raw"],
    "py": ["POST /order/memo", "POST /order/get"],
    "cs": ["GET /api/orders/one", "PUT /api/orders/memo", "PUT /api/orders/dapper"],
    "go": ["POST /order/memo", "GET /order/one"],
    "nj": ["POST /order/cancel", "POST /order/memo", "POST /order/alias"],
    "ph": ["POST /api/order/memo", "POST /api/order/raw"],
    "rb": ["GET /order", "POST /order/memo"],
    "jk": ["POST /coupon/use", "POST /coupon/edit", "POST /coupon/cancel"],
    "jq": ["PUT /post", "DELETE /post/dsl"],
    "nt": ["POST /order/cancel", "POST /order/prisma"],
    "dj": ["POST /order/cancel", "POST /order/ser"],
    "gg": ["PUT /post"],
    "nx": ["POST /api/doc"],
    "n": ["POST /bad/anyone", "POST /bad/member"],
    "f": ["ANY /bad/orders/<int:oid>", "DELETE /bad/orders/<int:oid>"],
}
SQL = [  # 구문 → 조건에 쓰인 열
    ("select * from orders where order_no = #{orderNo}", {"orderNo"}),
    ("update orders set memo = #{memo} where order_no = #{no} and member_no = #{memberNo}", {"no", "memberNo"}),
    ("delete from orders where id in (#{a}, #{b})", {"a", "b"}),
    ("insert into orders (id, memo) values (#{id}, #{memo})", set()),
    ("select 'where' as w, #{memo} = memo from t where no = #{no}", {"no"}),
    ("select * from t where name like '%${word}%' and no = ${no} and reg_dt > #{from}", {"no"}),
    ("select * from t where date_format(#{a}, #{b}) = reg_dt and id = #{id}", {"id"}),
    ("select * from t where id in <foreach collection=\"nos\" item=\"no\" open=\"(\" close=\")\" separator=\",\">#{no}</foreach>", {"nos"}),
    ("merge into t using dual on (id = #{id}) when matched then update set memo = #{memo}", {"id"}),
    ("select * from t where o.user_id = :userId and o.id = :id", {"userId", "id"}),
    ("delete from t where NO = #no# and MEMBER = #member:VARCHAR#", {"no", "member"}),
]
SESSION = {  # 로그인 세션에 담아 둔 값인가 (DB 세션은 아니다)
    True: ['session["userNo"]', "session[:member_id]", 'session.getAttribute("loginUser")', 'request.getSession(false).getAttribute(LOGIN)', "req.session.member.no", 'session.get("user_id")', "session.get(LOGIN_MEMBER)",
           'HttpContext.Session.GetInt32("UserId")', "$this->session->userdata('no')", "$request->session()->get('member')", "req.session?.user?.id", "Session::get('uid')", "session()->get('uid')"],
    False: ["db.session.delete(order)", "db.session.query(Order).filter(Order.id == oid)", "session.query(Order).get(oid)", "session.get(Order, oid)", "session.get(Order.class, id)", 'sqlSession.selectOne("o.find", no)',
            "sessionFactory.getCurrentSession().createQuery(q)", "sessionFactory.getCurrentSession().get(Order.class, id)", "session.execute(select(Order).where(Order.id == oid))", "SessionLocal()", "session.commit()",
            "request.getSession().getId()", "session.run('MATCH (n)')"],
}


def main() -> int:
    from analyzer.code.keys import in_session
    from analyzer.code.sqlkeys import keys
    bad, n = [], 0
    for q, want in SQL:
        n += 1
        got = {name for _col, name in keys(q)}
        if got != want:
            bad.append(f"SQL 조건: {q} → {got} (답 {want})")
    for want, texts in SESSION.items():
        for t in texts:
            n += 1
            if in_session(t) != want:
                bad.append(f"세션: {t} → {not want}")
    td = tmpdir.make("ca_key_")
    for name in SETS:
        seen = {}
        for c in run(td, name):
            e = c.get("entry") or {}
            if c["cat"] == "AUTHZ" and e.get("path"):
                seen.setdefault((c["repo"].split("/")[-1], f"{e['method']} {e['path']}"), []).append(c)
        for (repo, at), cs in seen.items():
            n += 1
            on = any(c["_in"] == "candidates" and ("key" in {x["kind"] for x in c["evidence"]} or any("IDOR" in f or "식별자" in f for f in c["flags"])) for c in cs)
            if on != (at in FLAG.get(repo, ())):
                bad.append(f"{repo} {at}: {'짚지 못했다' if at in FLAG.get(repo, ()) else '짚으면 안 된다'} {[c['flags'][:2] for c in cs]}")
        bad += [f"{r} {a}: 진입점을 찾지 못했다" for r in {x.split("/")[0] for x in SETS[name]} for a in FLAG.get(r, ()) if (r, a) not in seen]
    print(f"요청이 보낸 번호로 자료를 고르는 기능: {n}건 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
