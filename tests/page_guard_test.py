"""일을 하는 처리 함수가 로그인하지 않은 요청을 스스로 막는가.

함수마다 바로 위 줄에 답을 적어 둔다.
  blocks   로그인해야만 하는 일이 있고, 로그인하지 않으면 묻고 나서 아무 일도 하지 않는다
  after    거절하는 응답을 보내기는 하지만 끝내지 않아 그 뒤의 일이 그대로 실행된다
  present  토큰이 있는지만 보고 맞는지는 보지 않는다
  idle     로그인한 요청일 때만 일을 한다. 로그인하지 않으면 거절하지는 않고 건너뛴다
  some     로그인 확인이 다른 조건과 함께 걸려 있어 어떤 때만 거절한다
  open     로그인하지 않아도 로그인한 사람이 하는 일을 다 한다
  -        막는다고도 뚫렸다고도 말할 수 없다 (묻지 않는다 · 일부만 막는다 · 로그인 처리 자체다)"""
import contextlib
import io
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import tmpdir  # noqa: E402

SRC = {}
SRC["shop.js"] = r'''
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
// blocks
app.get('/a1', async (req, res) => { if (!req.session.userId) { return res.redirect('/'); } const o = await Order.findAll({ where: { owner: req.session.userId } }); res.json(o); });
// blocks
app.get('/a2', async (req, res) => {
  const { userId } = req.session;
  if (!userId) return res.status(400).json({ ok: false });
  res.json(await Order.findAll({ where: { owner: userId } }));
});
// after
app.post('/a3', async (req, res) => {
  if (!req.session.userId) { res.status(401).json({ error: 'login' }); }
  await Order.destroy({ where: { id: req.body.id } });
  res.json({ ok: true });
});
// blocks
app.post('/a4', async (req, res) => {
  if (!req.session.userId) { res.status(401).json({ error: 'login' }); }
  else { await Order.destroy({ where: { id: req.body.id } }); res.json({ ok: true }); }
});
// present
app.post('/a5', async (req, res) => {
  const token = req.headers.authorization;
  if (!token) return res.status(401).end();
  await Order.destroy({ where: { id: req.body.id } });
  res.json({ ok: true });
});
// blocks
app.post('/a6', async (req, res) => {
  const token = req.headers.authorization;
  try { req.user = jwt.verify(token, process.env.KEY); } catch (e) { return res.status(401).end(); }
  await Order.destroy({ where: { id: req.body.id } });
  res.json({ ok: true });
});
// open
app.post('/a7', async (req, res) => {
  // 로그인 확인은 session 을 쓰지 않는다
  if (!req.body.id) return res.status(400).end();
  await Order.destroy({ where: { id: req.body.id } });
  res.json({ ok: true });
});
// open
app.post('/login', async (req, res) => {
  const user = await User.findOne({ where: { email: req.body.email } });
  if (!user || !(await bcrypt.compare(req.body.password, user.password))) return res.status(401).end();
  req.session.userId = user.id; res.json({ ok: true });
});
// open
app.get('/a8', async (req, res) => {
  const user = await User.findByPk(req.params.userId);
  if (!user) return res.status(404).end();
  res.json(user);
});
// some
app.all('/a9', async (req, res) => {
  if (req.body.mode === 'edit') { if (!req.session.userId) return res.status(401).end(); await Order.update({}, {}); return res.end(); }
  await Order.create(req.body); res.end();
});
// open
app.get('/b1', async (req, res) => { const list = await Post.findAll(); if (req.session.userId) { await Log.create({}); } res.json(list); });
// blocks
app.get('/b2', async (req, res) => { const o = await Order.findAll({ where: { owner: req.user.id } }); res.json(o); });
// -
app.post('/b3', async (req, res) => { await Order.destroy({ where: { id: req.body.id } }); if (!req.session.userId) return res.status(401).end(); res.end(); });
// present
app.post('/c5', async (req, res) => { const h = req.headers.authorization; if (!h || !h.startsWith('Bearer ')) return res.status(401).end(); await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// blocks
app.post('/b5', async (req, res) => { const token = req.headers.authorization; if (!token) return res.status(401).end(); if (!(await looksFine(token))) return res.status(401).end(); await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// blocks
app.post('/b6', async (req, res, next) => { if (!req.session.userId) return next(new Error('login')); await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// blocks
app.post('/b7', async (req, res) => { req.session.userId || res.redirect('/login'); if (!req.session.userId) return; await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// -
app.get('/b8', async (req, res) => { let who = 'guest'; if (req.session.userId) { who = req.session.userId; } res.render('home', { who, menu: buildMenu(who) }); });
// -
app.post('/b9', async (req, res) => { let result = null; if (!result) { return res.status(400).end(); } await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// open
app.post('/c1', async (req, res) => { if (!req.session.userId) { res.locals.guest = true; } await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// after
app.post('/c2', async (req, res) => { if (!req.session.userId) res.redirect('/login'); const o = await Order.findOne({ where: { id: req.body.id } }); await o.destroy(); });
// present
app.post('/c3', async (req, res) => { if (!req.cookies.auth_token) { return res.redirect('/login'); } await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// blocks
app.post('/c4', (req, res) => { jwt.verify(req.cookies.auth_token, KEY, (err, me) => { if (err) return res.status(401).end(); Order.destroy({ where: { id: req.body.id } }); res.end(); }); });
// blocks
app.get('/b4', (req, res) => { User.findByPk(req.session.userId).then((user) => { if (!user) { return res.redirect('/login'); } user.update({ seen: 1 }); res.json(user); }); });
// blocks
app.get('/d1', async (req, res) => { if (req.session.userId) { const o = await Order.findAll(); return res.json(o); } res.status(401).end(); });
// blocks
app.get('/d2', async (req, res) => {
  if (req.isAuthenticated()) {
    if (req.query.all) { return res.json(await Order.findAll()); } else { return res.json(await Order.findOne({ where: { id: req.query.id } })); }
  }
  res.redirect('/');
});
// -
app.get('/d3', async (req, res) => { if (req.session.userId) { return res.json(await Order.findAll()); } res.json(await Post.findAll()); });
// -
app.get('/d4', async (req, res) => { const key = keys.find((k) => k.kid === req.query.kid); if (!key) return res.status(404).end(); await Order.create({ key }); res.end(); });
// present
app.get('/d5', async (req, res) => { const raw = req.cookies.session_data; if (!raw) return res.status(401).end(); const me = JSON.parse(Buffer.from(raw, 'base64').toString()); await Order.destroy({ where: { id: req.query.id } }); res.json(me); });
// present
app.get('/e1', async (req, res) => {
  const raw = req.cookies.auth_token;
  if (!raw) return res.status(401).end();
  const me = JSON.parse(Buffer.from(raw, 'base64').toString());
  const user = await User.findByPk(me.id);
  if (!user) return res.status(401).end();
  await Order.destroy({ where: { id: req.query.id } });
  res.json(user);
});
// blocks
app.get('/e2', async (req, res) => {
  const [body, sig] = req.cookies.auth_token.split('.');
  if (sig !== crypto.createHmac('sha256', KEY).update(body).digest('hex')) return res.status(401).end();
  const me = JSON.parse(Buffer.from(body, 'base64').toString());
  await Order.destroy({ where: { id: req.query.id, owner: me.id } });
  res.end();
});
// present
app.get('/e3', async (req, res) => {
  const me = jwt.decode(req.cookies.auth_token);
  if (!me || me.role !== 'admin') return res.status(403).end();
  await Order.destroy({ where: { id: req.query.id } });
  res.end();
});
// blocks
app.get('/e4', async (req, res) => {
  if (!req.cookies.auth_token) return res.status(401).end();
  const me = JSON.parse(atob(req.cookies.auth_token));
  if (me.sig !== signOf(me.id)) return res.status(401).end();
  await Order.destroy({ where: { id: req.query.id, owner: me.id } });
  res.end();
});
// blocks
app.post('/f1', async (req, res) => {
  if (!req.session.passport || !req.session.passport.user) return res.status(401).end();
  await Order.destroy({ where: { id: req.body.id } }); res.end();
});
// open
app.post('/f3', async (req, res) => {
  if (req.body.formToken !== req.session.token) return res.status(403).end();
  await Order.create(req.body); res.end();
});
// open
app.post('/f2', async (req, res) => {
  const user = await User.findOne({ where: { email: req.body.email } });
  if (!user) return res.status(401).json({ error: 'no such user' });
  await Mail.create({ to: user.email }); res.json({ ok: true });
});
async function authOf(req) {
  const id = req.session.userId;
  if (!id) return { ok: false, error: 'login' };
  return { ok: true, id };
}
// blocks
app.post('/g1', async (req, res) => { const a = await authOf(req); if (!a.ok) return res.status(400).json(a); await Order.create({ owner: a.id }); res.end(); });
// blocks
app.post('/g2', async (req, res) => {
  const { id, error } = await authOf(req);
  if (error) return res.status(400).end();
  await Order.create({ owner: id }); res.end();
});
// after
app.post('/g3', async (req, res) => {
  const a = await authOf(req);
  if (!a.ok) { res.status(401).json(a); }
  await Order.destroy({ where: { id: req.body.id } }); res.end();
});
// some
app.post('/g4', async (req, res) => {
  if (!req.session.userId && !(await isOpen(req.body.id))) return res.status(401).end();
  await Order.create(req.body); res.end();
});
// blocks
app.post('/g5', async (req, res) => {
  const stock = await Stock.count({});
  if (!req.session.userId) return res.status(401).end();
  if (stock < 1) return res.status(409).end();
  await Order.create(req.body); res.end();
});
// idle
app.post('/g6', async (req, res) => { if (req.session.userId) { await Order.destroy({ where: { id: req.body.id } }); } res.json({ ok: true }); });
// present
app.post('/g7', async (req, res) => { if (req.headers.authorization) { await Order.destroy({ where: { id: req.body.id } }); } res.json({ ok: true }); });
function askLogin(req, res) { if (!req.session.userId) { res.status(401).json({ error: 'login' }); return false; } return true; }
// after
app.post('/g8', async (req, res) => { askLogin(req, res); await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// blocks
app.post('/g9', async (req, res) => { if (!askLogin(req, res)) return; await Order.destroy({ where: { id: req.body.id } }); res.end(); });
// blocks
app.post('/h1', async (req, res) => {
  let member = false;
  if (req.session.userId) { member = true; }
  if (member) { await Order.destroy({ where: { id: req.body.id } }); res.end(); }
  else { res.redirect('/login'); }
});
// blocks
app.get('/i1/:id', async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (!order) return res.status(404).json({ error: 'no such order' });
  if (!req.user || order.userId !== req.user.id) return res.status(403).json({ error: 'not yours' });
  res.json(order);
});
// blocks
app.delete('/i2/:id', async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM orders WHERE id = $1', [req.params.id]);
  if (!req.session.uid) return res.status(401).end();
  await pool.query('DELETE FROM orders WHERE id = $1', [rows[0].id]);
  res.end();
});
// -
app.get('/i3/:id', async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  if (!req.user) return res.json({ id: order.id, total: order.total });
  await order.markSeen();
  res.json(order);
});
// -
app.get('/i4/:id', async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  const answer = { error: 'login', near: order };
  if (!req.user) return res.status(401).json(answer);
  res.json(order);
});
// -
app.get('/i5/:id', async (req, res) => {
  const page = await fetch(req.query.url);
  if (!req.user) return res.status(401).end();
  res.send(await page.text());
});
// open
app.get('/i6/:id', async (req, res) => {
  if (!req.user) res.status(401).end();
  const order = await Order.findByPk(req.params.id);
  res.json(order);
});
// blocks
app.get('/i7/:id', (req, res) => {
  db.query('SELECT * FROM orders WHERE id = ?', [req.params.id], (err, rows) => {
    if (!req.session.uid) return res.status(401).end();
    res.json(rows);
  });
});
// -
app.get('/i8/:id', (req, res) => {
  db.query('SELECT * FROM orders WHERE id = ?', [req.params.id], (err, rows) => {
    if (!req.session.uid) return res.status(401).json(rows);
    res.json(rows);
  });
});
// blocks
app.get('/j1', (req, res) => {
  if (!req.session.userId) return res.status(401).end();
  res.send('ok');
});
// -
app.get('/j2', (req, res) => {
  if (!req.query.name) return res.status(400).end();
  res.send('ok');
});
// blocks
app.post('/j3', async (req, res) => {
  const endpoint = req.body.endpoint;
  if (!req.session.userId) return res.status(401).end();
  if (!endpoint) return res.status(400).end();
  await Order.destroy({ where: { id: endpoint } });
  res.json({ ok: true });
});
// -
app.post('/j4', async (req, res) => {
  const endpoint = req.body.endpoint;
  if (!endpoint) return res.status(400).end();
  await Order.destroy({ where: { id: endpoint } });
  res.json({ ok: true });
});
'''
SRC["app/api/cart/route.ts"] = r'''
import { getServerSession } from 'next-auth';
import { prisma } from '@/lib/prisma';
// blocks
export async function POST(req: Request) {
  const session = await getServerSession(authOptions);
  if (!session?.user) return new Response('no', { status: 400 });
  const body = await req.json();
  await prisma.cart.create({ data: { ...body, userId: session.user.id } });
  return Response.json({ ok: true });
}
// -
export async function DELETE(req: Request) {
  const body = await req.json();
  await prisma.cart.delete({ where: { id: body.id } });
  return Response.json({ ok: true });
}
'''
SRC["views.py"] = r'''
from flask import Flask, session, request, redirect, render_template, jsonify, abort, g
from flask_login import current_user, login_user
app = Flask(__name__)
# blocks
@app.route("/p1", methods=["POST"])
def p1():
    if "uid" not in session:
        return redirect("/")
    db.session.execute("delete from t where id = :i", {"i": request.form["id"]})
    return "ok"
# blocks
@app.route("/p2")
def p2():
    uid = session.get("uid")
    if uid is None:
        return render_template("intro.html")
    return jsonify(Order.query.filter_by(owner=uid).all())
# open
@app.route("/p3", methods=["GET", "POST"])
def p3():
    if request.method == "POST":
        user = User.query.filter_by(name=request.form["name"]).first()
        if user is None or not user.check_password(request.form["pw"]):
            return "no", 401
        session["uid"] = user.id
        return redirect("/home")
    return render_template("login.html")
# open
@app.route("/p4", methods=["POST"])
def p4():
    token = request.form.get("token")
    if not token:
        return "no", 400
    Order.query.filter_by(id=request.form["id"]).delete()
    return "ok"
# -
@app.route("/p6", methods=["GET"])
def p6():
    raw = request.cookies.get("session_id")
    if raw:
        try:
            info = json.loads(base64.b64decode(raw).decode())
            if info.get("until"):
                return render_template("lab.html", name=info["name"])
        except Exception:
            pass
    return render_template("lab.html")
# open
@app.route("/p7", methods=["POST"])
def p7():
    try:
        me = decode_it(request.headers["Authorization"])
    except Exception:
        me = None
    Order.query.filter_by(id=request.form["id"]).delete()
    return jsonify(ok=True, me=me)
# blocks
@app.route("/p5", methods=["POST"])
def p5():
    token = request.headers.get("Authorization", "")
    user = User.query.filter_by(api_token=token).first()
    if not user:
        abort(401)
    Order.query.filter_by(id=request.form["id"]).delete()
    return "ok"
# blocks
@app.route("/q1", methods=["POST"])
def q1():
    if current_user.is_authenticated:
        Order.query.filter_by(id=request.form["id"]).delete()
        return "ok"
    return redirect("/")
# open
@app.route("/q2", methods=["POST"])
def q2():
    memo = Memo(text=request.form["text"], user=current_user.get_id())
    memo.save()
    return redirect("/memo")
# -
@app.route("/q3", methods=["GET", "POST"])
def q3():
    if request.method == "POST":
        found = authenticate(username=request.form["name"], password=request.form["pw"])
        if found is not None:
            if found.is_active:
                login_user(found)
                return redirect("/home")
            else:
                return redirect("/", 302)
        return render_template("login.html", failed=True)
    return render_template("login.html")

# present
@app.route("/r1", methods=["POST"])
def r1():
    raw = request.cookies.get("session")
    if not raw:
        return redirect("/")
    try:
        name = base64.b64decode(raw).decode().split(":")[0]
        if name in users:
            db.session.execute("DELETE FROM post WHERE owner = :o", {"o": name})
            return render_template("done.html", name=name)
    except Exception:
        pass
    return redirect("/")

# present
@app.route("/r2", methods=["POST"])
def r2():
    me = pickle.loads(base64.b64decode(request.cookies["auth_token"]))
    if not me:
        return redirect("/")
    db.session.execute("DELETE FROM post WHERE owner = :o", {"o": me["id"]})
    return "ok"

# blocks
@app.route("/r3", methods=["POST"])
def r3():
    try:
        me = URLSafeSerializer(KEY).loads(request.cookies["auth_token"])
    except BadSignature:
        return redirect("/")
    db.session.execute("DELETE FROM post WHERE owner = :o", {"o": me["id"]})
    return "ok"

# blocks
@app.route("/r4", methods=["POST"])
def r4():
    signer = URLSafeTimedSerializer(KEY)
    me = signer.loads(request.cookies.get("auth_token", ""))
    db.session.execute("DELETE FROM post WHERE owner = :o", {"o": me["id"]})
    return "ok"

# present
@app.route("/r5", methods=["POST"])
def r5():
    raw = request.headers.get("Authorization")
    if raw is None:
        return "no", 401
    me = jwt.decode(raw, options={"verify_signature": False})
    who = User.query.get(me["sub"])
    if who is None:
        return "no", 401
    db.session.execute("DELETE FROM post WHERE owner = :o", {"o": who.id})
    return "ok"
# -
@app.route("/s1", methods=["GET", "POST"])
def s1():
    form = UserLoginForm(request.form)
    if form.is_valid():
        login_user(form.get_user())
        return redirect("/")
    return render_template("login.html", form=form)
# open
@app.route("/s2", methods=["POST"])
def s2():
    member = Member.query.filter_by(name=request.form["name"]).first()
    if not member:
        return "no such member", 401
    db.session.execute("insert into mail values (:i)", {"i": member.id})
    db.session.commit()
    return "sent"
def token_box(header):
    if not header:
        return {"error": "no token"}
    try:
        return jwt.decode(header, SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        return {"error": "bad token"}
def who_is():
    uid = session.get("uid")
    if uid is None:
        return False, None
    return True, uid
def session_name():
    return session.get("username")
# blocks
@app.route("/t1", methods=["POST"])
def t1():
    got = token_box(request.headers.get("Authorization"))
    if "error" in got:
        return jsonify(got), 400
    db.session.execute("insert into oar values (:i)", {"i": request.form["id"]})
    db.session.commit()
    return "ok"
# blocks
@app.route("/t2", methods=["POST"])
def t2():
    ok, uid = who_is()
    if not ok:
        return "no", 400
    db.session.execute("insert into oar values (:i, :u)", {"i": request.form["id"], "u": uid})
    db.session.commit()
    return "ok"
# blocks
@app.route("/t3", methods=["POST"])
def t3():
    data = {"name": session_name()}
    if not data["name"]:
        return "no", 400
    data.update(request.get_json())
    db.session.execute("insert into oar values (:i, :u)", {"i": data["id"], "u": data["name"]})
    db.session.commit()
    return "ok"
# some
@app.route("/t4", methods=["POST"])
def t4():
    if not app.config["OPEN_HOUSE"] and not session.get("uid"):
        return "login", 401
    db.session.execute("insert into oar values (:i)", {"i": request.form["id"]})
    db.session.commit()
    return "ok"
# blocks
@app.route("/t5", methods=["POST"])
def t5():
    got = keeper.look(request.headers.get("Authorization"))
    if got.status != 1:
        return "no", 401
    db.session.execute("insert into oar values (:i)", {"i": request.form["id"]})
    db.session.commit()
    return "ok"
# open
@app.route("/t6", methods=["GET", "POST"])
def t6():
    me = session_name()
    if request.method == "POST":
        if me:
            abort(403)
        db.session.execute("insert into member values (:i)", {"i": request.form["id"]})
        db.session.commit()
    return "ok"
'''
SRC["DeskController.java"] = r'''
package kr.desk;
import org.springframework.stereotype.Controller;
@Controller
public class DeskController {
  private final DeskMapper mapper;
  // blocks
  @PostMapping("/j1")
  public String j1(HttpSession session, @RequestParam long id) {
    if (session.getAttribute("loginUser") == null) return "redirect:/";
    mapper.deleteDesk(id);
    return "desk/list";
  }
  // blocks
  @PostMapping("/j2")
  public String j2(HttpServletRequest request, long id) {
    MemberVO member = (MemberVO) request.getSession().getAttribute("member");
    if (member == null) { return "redirect:/home"; }
    mapper.deleteDesk(id);
    return "desk/list";
  }
  // blocks
  @PostMapping("/j3")
  public ResponseEntity<Void> j3(Principal principal, long id) {
    mapper.deleteDeskOf(principal.getName(), id);
    return ResponseEntity.ok().build();
  }
  // open
  @PostMapping("/j4")
  public String j4(@RequestParam String userId, long id) {
    if (userId == null) return "redirect:/";
    mapper.deleteDesk(id);
    return "desk/list";
  }
  // open
  @PostMapping("/k1")
  public Object k1(@RequestParam String username, @RequestParam String password) {
    List<Account> found = jdbc.query("select * from account where name = ?", (rs, i) -> new Account(rs.getString("username"), rs.getString("role")), username);
    if (found.isEmpty()) return fail("no such account");
    mapper.deleteDesk(1);
    return found.get(0);
  }
  // -
  @PostMapping("/k2")
  public Object k2(@RequestParam String kid, long id) {
    Optional<Key> key = keys.stream().filter(k -> k.getKid().equals(kid)).findFirst();
    if (!key.isPresent()) return fail("no key");
    mapper.deleteDesk(id);
    return ok();
  }
  // present
  @PostMapping("/k3")
  public Object k3(@CookieValue(value = "D_SESSION", required = false) String sessionCookie, long id) throws Exception {
    if (sessionCookie == null || sessionCookie.isEmpty()) return fail("login");
    Prefs prefs = json.readValue(Base64.getDecoder().decode(sessionCookie), Prefs.class);
    mapper.deleteDeskOf(prefs.getName(), id);
    return ok();
  }
  // blocks
  @PostMapping("/k4")
  public Object k4(@CookieValue(value = "D_SESSION", required = false) String sessionCookie, long id) throws Exception {
    if (sessionCookie == null) return fail("login");
    int at = sessionCookie.indexOf(".");
    byte[] body = Base64.getDecoder().decode(sessionCookie.substring(0, at));
    if (!MessageDigest.isEqual(mac(body), Base64.getDecoder().decode(sessionCookie.substring(at + 1)))) throw new BadSignature();
    mapper.deleteDeskOf(json.readValue(body, Prefs.class).getName(), id);
    return ok();
  }
  // present
  @PostMapping("/k5")
  public Object k5(@CookieValue(value = "D_SESSION", required = false) String sessionCookie, long id) throws Exception {
    if (sessionCookie == null || sessionCookie.isBlank()) return fail("login");
    Prefs said = json.readValue(Base64.getDecoder().decode(sessionCookie), Prefs.class);
    Member m = mapper.findMember(said.getId());
    if (m == null) return fail("login");
    mapper.deleteDeskOf(m.getName(), id);
    return ok();
  }
  // present
  @PostMapping("/k6")
  public Object k6(@CookieValue(value = "D_SESSION", required = false) String sessionCookie, long id) throws Exception {
    if (sessionCookie == null) return fail("login");
    Prefs said = (Prefs) new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(sessionCookie))).readObject();
    if (said.getRole() != Role.ADMIN) return fail("role");
    mapper.deleteDesk(id);
    return ok();
  }
  // after
  @PostMapping("/j5")
  public void j5(HttpServletRequest request, HttpServletResponse response, long id) throws IOException {
    if (request.getSession().getAttribute("member") == null) { response.sendRedirect("/login"); }
    mapper.deleteDesk(id);
  }
}
'''
SRC["edit.php"] = r'''<?php
// blocks
session_start();
if (!isset($_SESSION['uid'])) { header('Location: index.php'); exit; }
mysqli_query($conn, "UPDATE post SET title = 'x' WHERE id = 1");
?>
'''
SRC["drop.php"] = r'''<?php
// after
session_start();
if (!isset($_SESSION['uid'])) { header('Location: login.php'); }
mysqli_query($conn, "DELETE FROM post WHERE id = 1");
?>
'''
SRC["inc/check.php"] = r'''<?php
// -
session_start();
if (empty($_SESSION['uid'])) { echo "<script>alert('login')</script>"; exit; }
'''
SRC["list.php"] = r'''<?php
// blocks
define('ROOT', './');
require_once ROOT . 'inc/check.php';
$rows = mysqli_query($conn, "SELECT * FROM post");
?>
<table><?php foreach ($rows as $r): ?><tr><td><?= $r['title'] ?></td></tr><?php endforeach; ?></table>
'''
SRC["free.php"] = r'''<?php
// open
session_start();
$name = isset($_SESSION['uid']) ? $_SESSION['uid'] : 'guest';
$rows = mysqli_query($conn, "SELECT * FROM post");
'''
SRC["mode.php"] = r'''<?php
// some
session_start();
if ((mode_now() == 'high' || mode_now() == 'max') && $_SESSION['uid'] != 'boss') { echo 'denied'; exit; }
$rows = mysqli_query($conn, "SELECT * FROM post");
'''
SRC["nav.php"] = r'''<nav><?php
// -
if (isset($_SESSION['user'])) { echo ucfirst($_SESSION['user']); } else { echo "<form action='login.php'></form>"; }
?></nav>
'''
SRC["go.php"] = r'''<?php
// -
session_start();
include("nav.php");
if (isset($_GET['forward'])) { $forward = $_GET['forward']; if (strlen($forward) > 0) { header("Location: " . $forward); } }
'''
SRC["thaw.php"] = r'''<?php
// present
if (!isset($_COOKIE['auth_token'])) { header('Location: login.php'); exit; }
$me = unserialize(base64_decode($_COOKIE['auth_token']));
if ($me['role'] !== 'admin') { header('Location: login.php'); exit; }
mysqli_query($conn, "DELETE FROM post WHERE id = 1");
'''
SRC["sealed.php"] = r'''<?php
// blocks
if (!isset($_COOKIE['auth_token'])) { header('Location: login.php'); exit; }
list($body, $mac) = explode('.', $_COOKIE['auth_token']);
if (!hash_equals(hash_hmac('sha256', $body, KEY), $mac)) { header('Location: login.php'); exit; }
$me = json_decode(base64_decode($body), true);
mysqli_query($conn, "DELETE FROM post WHERE id = 1");
'''
SRC["short.php"] = r'''<?php
// blocks
session_start();
isset($_SESSION['uid']) or die('login');
mysqli_query($conn, "DELETE FROM post WHERE id = 1");
'''
SRC["staff.php"] = r'''<?php
// blocks
include 'inc/perm.php';
page_open(array('login', 'staff'));
$rows = mysqli_query($conn, "SELECT * FROM salary");
'''
SRC["inc/perm.php"] = r'''<?php
// -
function page_open($need) {
  if (in_array('login', $need)) {
    if (!isset($_SESSION['uid'])) { header('Location: /'); exit; }
  }
}
'''
SRC["main.go"] = r'''
package main

import (
	"net/http"
	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
)

// blocks
func dropBoat(c *gin.Context) {
	s := sessions.Default(c)
	if s.Get("uid") == nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false})
		return
	}
	db.Exec("DELETE FROM boat WHERE id = ?", c.Param("id"))
	c.JSON(200, gin.H{"ok": true})
}

// after
func dropPier(c *gin.Context) {
	s := sessions.Default(c)
	if s.Get("uid") == nil {
		c.JSON(401, gin.H{"ok": false})
	}
	db.Exec("DELETE FROM pier WHERE id = ?", c.Param("id"))
	c.JSON(200, gin.H{"ok": true})
}

// blocks
func dropNet(c *gin.Context) {
	uid := c.MustGet("userID").(int64)
	db.Exec("DELETE FROM net WHERE id = ? AND owner = ?", c.Param("id"), uid)
	c.JSON(200, gin.H{"ok": true})
}

// -
func dropSail(c *gin.Context) {
	conn := c.MustGet("db").(*sql.DB)
	conn.Exec("DELETE FROM sail WHERE id = ?", c.Param("id"))
	c.JSON(200, gin.H{"ok": true})
}

// blocks
func dropRope(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_token")
	if err != nil {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	user, err := findUserByToken(cookie.Value)
	if err != nil {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	db.Exec("DELETE FROM rope WHERE id = ? AND owner = ?", r.FormValue("id"), user.ID)
}

// present
func dropBuoy(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_token")
	if err != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(cookie.Value)
	if err != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	var me Member
	if err := json.Unmarshal(raw, &me); err != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	db.Exec("DELETE FROM buoy WHERE id = ? AND owner = ?", r.FormValue("id"), me.ID)
}

func findUserByToken(token string) (*User, error) {
	var u User
	err := db.QueryRow("SELECT id FROM users WHERE token = ?", token).Scan(&u.ID)
	return &u, err
}

// blocks
func dropOar(w http.ResponseWriter, r *http.Request) {
	name, pass, ok := r.BasicAuth()
	if !ok || !oarKeeper(name, pass) {
		http.Error(w, "no", http.StatusBadRequest)
		return
	}
	db.Exec("DELETE FROM oar WHERE id = ?", r.FormValue("id"))
}
func oarKeeper(name string, pass string) bool {
	return name == os.Getenv("OAR_NAME") && pass == os.Getenv("OAR_PASS")
}

func gate(r *http.Request) error {
	if os.Getenv("OPEN_HOUSE") == "1" {
		return nil
	}
	c, err := r.Cookie("session_token")
	if err != nil {
		return errors.New("login")
	}
	if _, err := findUserByToken(c.Value); err != nil {
		return errors.New("login")
	}
	return nil
}

// some
func dropHook(w http.ResponseWriter, r *http.Request) {
	if err := gate(r); err != nil {
		http.Error(w, "no", http.StatusUnauthorized)
		return
	}
	db.Exec("DELETE FROM hook WHERE id = ?", r.FormValue("id"))
}
'''

SRC["Reefs.cs"] = r'''
using Microsoft.AspNetCore.Mvc;
namespace Reef;
public class ReefController : Controller {
  private readonly ReefDb _db;
  // blocks
  [HttpPost("/x1")]
  public async Task<IActionResult> X1(int id) {
    var uid = HttpContext.Session.GetInt32("userId");
    if (uid == null) return RedirectToAction("Login", "Home");
    _db.Reefs.Remove(await _db.Reefs.FindAsync(id));
    await _db.SaveChangesAsync();
    return Ok();
  }
  // present
  [HttpPost("/x2")]
  public async Task<IActionResult> X2(int id) {
    var raw = Request.Cookies["auth_token"];
    if (string.IsNullOrEmpty(raw)) return Unauthorized();
    var me = JsonSerializer.Deserialize<Diver>(Convert.FromBase64String(raw));
    if (me.Role != "admin") return Forbid();
    _db.Reefs.Remove(await _db.Reefs.FindAsync(id));
    await _db.SaveChangesAsync();
    return Ok();
  }
  // blocks
  [HttpPost("/x3")]
  public async Task<IActionResult> X3(int id) {
    if (!User.Identity.IsAuthenticated) { return Challenge(); }
    _db.Reefs.Remove(await _db.Reefs.FindAsync(id));
    await _db.SaveChangesAsync();
    return Ok();
  }
  // -
  [HttpPost("/x4")]
  public async Task<IActionResult> X4(int id) {
    var reef = await _db.Reefs.FindAsync(id);
    if (reef == null) return NotFound();
    _db.Reefs.Remove(reef);
    await _db.SaveChangesAsync();
    return Ok();
  }
}
'''
SRC["PondController.kt"] = r'''
package kr.pond
@RestController
class PondController(private val ponds: PondService) {
  // blocks
  @PostMapping("/y1")
  fun y1(session: HttpSession, id: Long): ResponseEntity<Any> {
    val me = session.getAttribute("loginUser") ?: return ResponseEntity.status(401).build()
    ponds.deletePond(id)
    return ResponseEntity.ok().build()
  }
  // blocks
  @PostMapping("/y2")
  fun y2(request: HttpServletRequest, id: Long): ResponseEntity<Any> {
    if (request.session.getAttribute("loginUser") == null) {
      return ResponseEntity.status(401).build()
    }
    ponds.deletePond(id)
    return ResponseEntity.ok().build()
  }
  // -
  @PostMapping("/y3")
  fun y3(id: Long): ResponseEntity<Any> {
    val pond = ponds.findPond(id) ?: return ResponseEntity.notFound().build()
    ponds.deletePond(pond.id)
    return ResponseEntity.ok().build()
  }
}
'''
SRC["boats_controller.rb"] = r'''
class BoatsController < ApplicationController
  # blocks
  def z1
    return redirect_to("/login") unless session[:user_id]
    Boat.find(params[:id]).destroy
    head :ok
  end

  # after
  def z2
    redirect_to "/login" if session[:user_id].nil?
    Boat.find(params[:id]).destroy
  end

  # present
  def z3
    raw = cookies[:auth_token]
    return head(:unauthorized) if raw.blank?
    me = JSON.parse(Base64.decode64(raw))
    return head(:forbidden) unless me["role"] == "admin"
    Boat.find(params[:id]).destroy
    head :ok
  end

  # blocks
  def z4
    me = User.find_by(token: request.headers["X-Auth-Token"])
    return head(:unauthorized) if me.nil?
    Boat.find(params[:id]).destroy
    head :ok
  end
end
'''


# 설정이 켜져 있으면 확인하지 않는 로그인 확인 + 세션 안의 묶음을 참조로 가져다 쓴다
SRC["port/inc/page.inc.php"] = r'''
<?php
function &portSession() {
  if (!isset($_SESSION['port'])) { $_SESSION['port'] = array(); }
  return $_SESSION['port'];
}
function portLoggedIn() {
  global $_PORT;
  if (array_key_exists("skip_login", $_PORT) && $_PORT['skip_login']) { return true; }
  $box =& portSession();
  return isset($box['username']);
}
function portGo($to) { session_commit(); header("Location: $to"); exit; }
function portOpen($needs) {
  if (in_array('member', $needs)) {
    if (!portLoggedIn()) { portGo('login.php'); }
  }
}
function portStrict() {
  $box =& portSession();
  if (!isset($box['username'])) { portGo('login.php'); }
}
function portToken($sent, $kept, $to) { if ($sent !== $kept || !isset($kept)) { portGo($to); } }
'''
SRC["port/berth.php"] = r'''
# some
<?php
require_once 'inc/page.inc.php';
portOpen(array('member'));
$r = mysqli_query($db, "delete from berth where id = " . $_POST['id']);
echo mysqli_affected_rows($db);
'''
SRC["port/crane.php"] = r'''
# blocks
<?php
require_once 'inc/page.inc.php';
portStrict();
$r = mysqli_query($db, "delete from crane where id = " . $_POST['id']);
echo mysqli_affected_rows($db);
'''
SRC["port/gulls.php"] = r'''
# open
<?php
require_once 'inc/page.inc.php';
portToken($_REQUEST['form_token'], $_SESSION['session_token'], 'gulls.php');
$r = mysqli_query($db, "insert into gulls values (" . $_POST['id'] . ")");
echo mysqli_affected_rows($db);
'''
SRC["port/cargo.php"] = r'''
# blocks
<?php
session_start();
if (!isset($_SESSION['port']['uid'])) { header('Location: login.php'); exit; }
$r = mysqli_query($db, "select * from cargo where owner = " . $_SESSION['port']['uid']);
echo json_encode(mysqli_fetch_all($r));
'''
SRC["port/tides.php"] = r'''
# some
<?php
if (portLevel() == 'high' && !isset($_SESSION['port']['uid'])) { print json_encode(array("result" => "fail")); exit; }
$r = mysqli_query($db, "select * from tides");
while ($row = mysqli_fetch_row($r)) { $rows[] = $row; }
print json_encode($rows);
exit;
'''


SRC["port/ropes.php"] = r'''
# blocks
<?php
function ropeUser() {
  if (!isset($_SESSION['uid'])) { return array('ok' => false, 'msg' => 'login'); }
  return array('ok' => true, 'uid' => $_SESSION['uid']);
}
$who = ropeUser();
if (!$who['ok']) { echo json_encode($who); exit; }
$r = mysqli_query($db, "delete from rope where owner = " . $who['uid']);
echo mysqli_affected_rows($db);
'''


SRC["port/inc/desk.inc.php"] = r'''
<?php
class PortSession { protected $uid = 0; function currentUser() { return $this->uid; } }
class Port { static $s; static function currentUser() { return Port::$s->currentUser(); } static function away($to) { header("Location: " . $to); exit; } }
'''
SRC["port/desk.php"] = r'''
# blocks
<?php
require_once 'inc/desk.inc.php';
if (Port::currentUser()) {
  $r = mysqli_query($db, "delete from desk where id = " . $_POST['id']);
  echo mysqli_affected_rows($db);
} else {
  Port::away('login.php');
}
'''


SRC["port/desk2.php"] = r'''
# idle
<?php
require_once 'inc/desk.inc.php';
if (Port::currentUser() && Port::may('desk')) {
  $r = mysqli_query($db, "delete from desk where id = " . $_POST['id']);
  echo json_encode(array('ok' => true));
} else {
  echo json_encode(array('ok' => false, 'message' => 'You may not do this'));
}
'''


SRC["PierServlet.java"] = r'''
import javax.servlet.http.*;
public class PierServlet extends HttpServlet {
  // blocks
  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException { move(request, response); }
  private void move(HttpServletRequest request, HttpServletResponse response) throws IOException {
    HttpSession session = request.getSession();
    String from = (String) session.getAttribute("user");
    String to = request.getParameter("to");
    if (from == null || to == null) { response.sendRedirect("index.jsp"); return; }
    jdbc.update("update pier set owner = ? where owner = ?", to, from);
    response.sendRedirect("done.jsp");
  }
  // blocks
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
    boolean in = false;
    HttpSession session = request.getSession();
    if (session != null) { if (session.getAttribute("loggedin") != null) { in = (boolean) session.getAttribute("loggedin"); } }
    if (in) { jdbc.update("update pier set seen = 1"); response.sendRedirect("index.jsp"); }
    else { response.sendRedirect("login.jsp"); }
  }
}
'''


SRC["isle.py"] = r'''
from django.shortcuts import render, redirect
# blocks
def tasks(request, project_id):
    user = request.user
    proj = Project.objects.get(pk=project_id)
    if user.is_authenticated():
        if user.has_perm('can_change_task'):
            if request.method == 'POST':
                Task.objects.get(pk=request.POST.get('taskid')).people.add(user)
                return redirect('/tasks/')
            return render(request, 'tasks.html', {'tasks': Task.objects.filter(project=proj)})
        return redirect('/tasks/', {'permission': False})
    return redirect('/tasks/', {'logged_in': False})
# -
def board(request, project_id):
    proj = Project.objects.get(pk=project_id)
    context = {'project': proj}
    if not request.user.is_authenticated:
        return render(request, 'short.html', context)
    proj.seen_by.add(request.user)
    return render(request, 'full.html', context)
'''
SRC["IsleController.java"] = r'''
import org.springframework.web.bind.annotation.*;
@RestController
public class IsleController {
  // blocks
  @GetMapping("/isles/{id}") public Isle one(@PathVariable Long id, HttpSession session) {
    Isle isle = isles.findById(id);
    if (session.getAttribute("loginUser") == null) { throw new AccessDeniedException("login"); }
    return isle;
  }
  // -
  @GetMapping("/isles/{id}/short") public Object half(@PathVariable Long id, HttpSession session) {
    Isle isle = isles.findById(id);
    if (session.getAttribute("loginUser") == null) { return isle.getName(); }
    isles.save(isle.seen());
    return isle;
  }
}
'''
SRC["isle.php"] = r'''<?php
// -
session_start();
$rows = $db->query("SELECT * FROM isle");
while ($row = $rows->fetch()) { echo $row['name']; }
if (!isset($_SESSION['uid'])) { header('Location: login.php'); exit; }
$db->exec("DELETE FROM isle WHERE id = " . (int) $_GET['id']);
'''
SRC["isle2.php"] = r'''<?php
// blocks
session_start();
$rows = $db->query("SELECT * FROM isle");
if (!isset($_SESSION['uid'])) { header('Location: login.php'); exit; }
while ($row = $rows->fetch()) { echo $row['name']; }
'''
SRC["isle3.php"] = r'''<?php
// after
session_start();
if (!isset($_SESSION['uid'])) { header('Location: login.php'); }
$rows = $db->query("SELECT * FROM isle");
while ($row = $rows->fetch()) { echo $row['name']; }
'''


def main() -> int:
    from analyzer.code import graph as G
    from analyzer.code.auth import AuthDetector
    from analyzer.inventory import scan_repo
    td, bad, n, show = tmpdir.make("ca_page_"), [], 0, "-v" in sys.argv
    top = td / "src"
    for name, text in SRC.items():
        p = top / "app" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text.lstrip("\n"), encoding="utf-8")
    with contextlib.redirect_stdout(io.StringIO()):
        f = Path(G.extract_repo(str(top / "app"), str(top), str(Path(tempfile.mkdtemp(dir=td)))))
        g = G.Graph(top, {"app": scan_repo(top / "app", top)})
        g.load([f])
        g.build()
    ps = AuthDetector(g).off.passes
    for name in SRC:
        lines = SRC[name].lstrip("\n").split("\n")
        for i, l in enumerate(lines):
            want = l.strip().lstrip("/#").strip()
            if want not in ("blocks", "after", "present", "idle", "some", "open", "-"):
                continue
            n += 1
            if name.endswith(".php"):
                fn = g.funcs[g.file_scope[("app", name)]]
            else:                                            # 바로 아래에서 시작하는 함수
                fs = sorted((x for x in g.funcs_in_file("app", name) if x["kind"] != "file" and x["line"] > i + 1), key=lambda x: (x["line"], x["end_line"] * -1))
                fn = fs[0] if fs else None
            got, r = ps.page(fn, "POST" if "POST" in lines[i + 1] else "") if fn else ("함수 없음", None)
            if show:
                print(f"{name}:{i + 2} {got or '-':8} {r and r.where} {r and r.late} leak={r and r.leak}")
            if (got or "-") != want:
                bad.append(f"{name}:{i + 2} → {got or '-'} (바란 것 {want}) {lines[i + 1].strip()[:80]}" + (f" | 묻기 {r.asked} 새는 길 {r.leak} 끝 {r.out} 자리 {r.where} 한 일 {sorted(r.did.values(), key=lambda x: x[1])}" if r else ""))
    print(f"처리 함수가 스스로 막는가: {n}개 가운데 틀린 것 {len(bad)}")
    for b in bad:
        print("  ✘", b[:600])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
