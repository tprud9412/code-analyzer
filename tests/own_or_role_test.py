"""본인 확인과 역할 확인·로그인 확인을 구분하는가 (analyzer/code/logic.py), 인증값을 견주는 줄을 바로 찾는가 (analyzer/code/abuse.py).

  세션이 있는지, 역할이 무엇인지만 보고 번호로 바로 꺼내는 기능은 남의 것을 볼 수 있다. 표본은 이 시험을 위해 지어낸 것이다.

  python tests/own_or_role_test.py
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
from analyzer.code.abuse import answer_line
from analyzer.code.keys import attached
from analyzer.code.logic import _doc_lines, _error_page, only_role, pre_login, principal_at

POM = "<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>\n"
SRC = {
    "jsp": {"pom.xml": "<project><artifactId>shop</artifactId></project>\n", "src/main/webapp/WEB-INF/web.xml": "<web-app></web-app>\n",
            "src/main/webapp/bad/mail.jsp": """<%@ include file="/header.jsp" %>
<%@page import="java.sql.*"%>
<%
if (session.getAttribute("isLoggedIn") != null) {
  Connection con = new DBConnect().connect();
  String email = request.getParameter("email");
  String id = request.getParameter("id");
  if (email != null && id != null) {
    PreparedStatement ps = con.prepareStatement("update users set email=? where id=?");
    ps.setString(1, email); ps.setString(2, id);
    ps.executeUpdate();
  }
}
%>
"""},
    "spring": {"pom.xml": POM, "src/main/java/a/ReportController.java": """package a;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
@RestController
public class ReportController {
  private final ReportRepository reports;
  ReportController(ReportRepository reports) { this.reports = reports; }
  @PutMapping("/bad/reports/{id}")
  public Report bad(@AuthenticationPrincipal LoginUser user, @PathVariable Long id, @RequestBody String memo) {
    if (user.getRole() != Role.MECHANIC) {
      throw new ForbiddenException();
    }
    Report r = reports.findById(id).orElseThrow();
    r.setMemo(memo);
    return reports.save(r);
  }
  @PutMapping("/ok/reports/{id}")
  public Report ok(@AuthenticationPrincipal LoginUser user, @PathVariable Long id, @RequestBody String memo) {
    Report r = reports.findById(id).orElseThrow();
    if (user.getRole() != Role.MECHANIC || !r.getMechanicId().equals(user.getId())) {
      throw new ForbiddenException();
    }
    r.setMemo(memo);
    return reports.save(r);
  }
}
"""},
    "drf": {"requirements.txt": "django\ndjangorestframework\n", "shop/urls.py": """from django.urls import path
from . import views
urlpatterns = [path("bad/reports/<int:report_id>", views.BadView.as_view()), path("ok/reports/<int:report_id>", views.OkView.as_view())]
""", "shop/views.py": """from rest_framework.views import APIView
from rest_framework.response import Response
from .auth import jwt_auth_required
from .models import Report, User


class BadView(APIView):
    @jwt_auth_required
    def post(self, request, user=None, report_id=None):
        if user.role != User.ROLE_CHOICES.MECH:
            return Response({}, status=401)
        report = Report.objects.get(id=report_id)
        report.memo = request.data["memo"]
        report.save()
        return Response({})


class OkView(APIView):
    @jwt_auth_required
    def post(self, request, user=None, report_id=None):
        report = Report.objects.get(id=report_id)
        if report.mechanic_id != user.id:
            return Response({}, status=403)
        report.memo = request.data["memo"]
        report.save()
        return Response({})
"""},
}
# 도구 설명글과 오류 글에 적힌 'authentication' 은 로그인한 사람을 쓰는 것이 아니다. 앞의 검사가 요청에 실어 둔 사람은 맞다
SRC["words"] = {"package.json": '{"name":"w","dependencies":{"express":"4","jsonwebtoken":"9","mongoose":"8"}}', "src/app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const Note = require('./note');
const app = express();
function login(req, res, next) {
  try { req.decoded = jwt.verify(req.headers.authorization, process.env.SECRET); next(); }
  catch (e) { res.status(401).json({ error: 'Authentication failed' }); }
}
app.delete('/bad/notes/:id', login, async (req, res) => {
  try {
    await Note.findByIdAndDelete(req.params.id);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: 'Authentication failed for principal' }); }
});
app.delete('/ok/notes/:id', login, async (req, res) => {
  const note = await Note.findById(req.params.id);
  if (note.owner !== req.decoded.user) return res.status(403).end();
  await note.deleteOne();
  res.json({ ok: true });
});
app.listen(3000);
""", "src/note.js": """const mongoose = require('mongoose');
module.exports = mongoose.model('Note', new mongoose.Schema({ owner: String, text: String }));
"""}
WHO = [("raise ValueError('Authentication failed')", False), ('log.info("no principal given")', False), ("x = 1  # principal of the caller", False), ("String n = principal.getName();", True),
       ("const u = `${principal.id}`;", True), ("name = authentication.getName()", True), ("owner = request.user.id", True)]
HELD = [("req.decoded.user", "js", True), ("req.auth.userId", "js", True), ("req.session.username", "js", True), ("req.jwtPayload.sub", "js", True), ("req.body.user", "js", False),
        ("req.headers.authorization", "js", False), ("req.query.userId", "js", False)]
BEFORE = [("/graphql#Mutation.login", True), ("/graphql#Mutation.deleteNote", False), ("/api/auth/login", True), ("/kakaoLogin", True), ("/login-history", False), ("/member/find-id", True), ("/orders/check", False),
          ("/_health", True), ("/robots.txt", True), ("/static/favicon", True), ("/health/records", False), ("/robots", False)]
# 라우트나 상위 클래스에 걸어 둔 확인이 역할까지 보는가: 남의 것을 지우는 관리 기능 앞에 역할 확인이 있으면 role, 로그인만 보면 login
SRC["exrole"] = {"package.json": '{"name":"r","dependencies":{"express":"4","jsonwebtoken":"9","mongoose":"8"}}', "src/gate.js": """const jwt = require('jsonwebtoken');
exports.protect = (req, res, next) => {
  try {
    const seen = jwt.verify(req.headers.authorization, process.env.KEY);
    req.user = { id: seen.id, role: seen.role };
  } catch (e) {
    return res.status(401).json({ message: 'login' });
  }
  if (!req.user.role) return res.status(401).end();
  next();
};
exports.restrictTo = (...allowed) => (req, res, next) => {
  if (!allowed.includes(req.user.role)) return res.status(403).json({ message: 'no' });
  next();
};
exports.notVisitor = (req, res, next) => {
  if (req.user.role === 'user') return res.status(403).end();
  next();
};
exports.listed = (req, res, next) => {
  if (![Role.User, Role.Chief].includes(req.user.role)) return res.status(403).end();
  next();
};
exports.known = (req, res, next) => {
  if (req.user.role === 'user' || req.user.role === 'chief') return next();
  return res.status(403).end();
};
""", "src/app.js": """const express = require('express');
const { protect, restrictTo, notVisitor, listed, known } = require('./gate');
const Crew = require('./crew');
const app = express();
app.delete('/admin/role/crews/:id', protect, restrictTo('chief'), async (req, res) => { await Crew.findByIdAndDelete(req.params.id); res.end(); });
app.delete('/admin/login/crews/:id', protect, async (req, res) => { await Crew.findByIdAndDelete(req.params.id); res.end(); });
app.delete('/admin/role/decks/:id', protect, notVisitor, async (req, res) => { await Crew.findByIdAndDelete(req.params.id); res.end(); });
app.delete('/admin/login/decks/:id', protect, listed, async (req, res) => { await Crew.findByIdAndDelete(req.params.id); res.end(); });
app.delete('/admin/login/masts/:id', protect, known, async (req, res) => { await Crew.findByIdAndDelete(req.params.id); res.end(); });
app.listen(3000);
""", "src/crew.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('Crew', new mongoose.Schema({ name: String }));\n"}
SRC["gorole"] = {"go.mod": "module ship\n\ngo 1.24\n\nrequire github.com/gin-gonic/gin v1.11.0\n", "gate/gate.go": """package gate

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func Known() gin.HandlerFunc {
	return func(c *gin.Context) {
		u := lookup(c.GetHeader("Authorization"))
		if u == nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("user", u)
		c.Next()
	}
}

func Allowed(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		u := c.MustGet("user").(*User)
		for _, r := range roles {
			if u.Role == r {
				c.Next()
				return
			}
		}
		c.AbortWithStatus(http.StatusForbidden)
	}
}
""", "main.go": """package main

import (
	"ship/gate"

	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.New()
	r.Use(one(), two(), three(), four(), five(), six(), seven(), eight(), nine(), ten())
	g := r.Group("/admin")
	g.Use(gate.Known())
	g.DELETE("/login/crews/:id", drop)
	g.Use(gate.Allowed("chief"))
	g.DELETE("/role/crews/:id", remove)
	r.Run()
}

func drop(c *gin.Context) {
	db.Exec("DELETE FROM crew WHERE id = ?", c.Param("id"))
}

func remove(c *gin.Context) {
	db.Exec("DELETE FROM crew WHERE id = ?", c.Param("id"))
}
"""}
_BASE = """<?php
namespace App\\Controller;
use Cake\\Controller\\Controller;
use Cake\\Event\\EventInterface;
use Cake\\Http\\Exception\\ForbiddenException;
class AppController extends Controller {
    public function beforeFilter(EventInterface $event) {
        parent::beforeFilter($event);
%s
    }
    private function checkPermission() {
        return $this->Rules->check($this->request->getPath(), $this->Auth->user('group_id'));
    }
}
"""
_CREW = """<?php
namespace App\\Controller\\Admin;
use App\\Controller\\AppController;
class CrewsController extends AppController {
    public function delete($id) {
        $crew = $this->Crews->get($id);
        $this->Crews->delete($crew);
        return $this->redirect(['action' => 'index']);
    }
}
"""
SRC["cakerole"] = {"composer.json": '{"require":{"cakephp/cakephp":"5.*"}}', "src/Controller/Admin/CrewsController.php": _CREW, "src/Controller/AppController.php": _BASE % """        $this->Rules->checkLogin($this->request);
        if (!$this->checkPermission()) {
            throw new ForbiddenException('no');
        }"""}
SRC["cakelogin"] = {"composer.json": '{"require":{"cakephp/cakephp":"5.*"}}', "src/Controller/Admin/CrewsController.php": _CREW, "src/Controller/AppController.php": _BASE % "        $this->Rules->checkLogin($this->request);"}
ROLE_SEEN = {"exrole /admin/role/crews/:id": True, "exrole /admin/login/crews/:id": False, "exrole /admin/role/decks/:id": True, "exrole /admin/login/decks/:id": False, "exrole /admin/login/masts/:id": False,
             "gorole /admin/role/crews/{id}": True, "gorole /admin/login/crews/{id}": False, "cakerole /admin/crews/delete": True, "cakelogin /admin/crews/delete": False}
ERRORS = [("/error/401.php", True), ("/_internal/error/404-not-found.html", True), ("/orders/42", False), ("/orders/{id}", False), ("/v1/500won", False), ("/coupon/1234", False), ("/coupon/4000", False), ("/500", True)]
DOCS = [(["def f(a,", "      b):", '    """authentication', "    principal", '    """', "    return a"], (2, 5)), (["@tool", "def f(a): ", "    'one line'", "    return a"], (2, 3)), (["def f(a):", "    return 'x'"], (0, 0)),
        (["async def f():", "    # note", '    r"""one"""', "    pass"], (2, 3))]
ROLE_ONLY = [("if user.role != User.ROLE_CHOICES.MECH:", {"user"}, True), ("if request.user.is_staff:", (), True), ("if (currentUser.getAuthorities().contains(ADMIN)) {", (), True), ("if ($request->user()->role !== 'doctor') abort(403);", (), True),
             ("if (order.getUserId() != user.getId()) {", {"user"}, False), ("if (user.role !== 'admin' && order.userId !== user.id) {", {"user"}, False), ("if (!user.isAdmin() && !order.isOwnedBy(user)) {", {"user"}, False),
             ("if order.user != user:", {"user"}, False), ("if (user.getEmail().equals(order.getEmail())) {", {"user"}, False), ("if (total > 3) {", {"user"}, False)]
ANSWER = [("if (smsCode.equals(saved)) {", "java", True), ("if (authcode != saved)", "javascript", True), ("if (row.code !== req.body.code) {", "javascript", True), ("if ($row->code != $code)", "php", True), ("if ($pin != $row['pin'])", "php", True),
          ("return @otp == params[:otp]", "ruby", True), ("@otp.verify(params[:code])", "ruby", True), ("if (!bcrypt.compareSync(pw, user.password)) {", "javascript", True), ("if not hmac.compare_digest(token, expected):", "python", True),
          ('@PostMapping("/crypto/signing/verify")', "java", False), ('@app.post("/verify-code")', "python", False), ("if (CryptoUtil.verifyMessage(modulus, signature, pair.getPublic())) {", "java", False), ("if (statusCode == 200) {", "javascript", False),
          ("if (res.status_code != 200)", "python", False), ("if err.code == 11000", "python", False), ("if (error?.code === 'P2002') {", "typescript", False), ("raw = base64.b64decode(y); check(raw)", "python", False), ("if (countryCode == 'KR')", "javascript", False), ("if mapping == 1:", "python", False)]


def main() -> int:
    bad = [f"역할만 보는 줄 {'이다' if want else '이 아니다'}: {s}" for s, mine, want in ROLE_ONLY if only_role(s, set(mine)) != want]
    bad += [f"인증값을 견주는 줄 {'이다' if want else '이 아니다'}: {s}" for s, lang, want in ANSWER if answer_line(s, lang) != want]
    bad += [f"로그인한 사람을 {'가리킨다' if want else '가리키지 않는다'}: {s}" for s, want in WHO if bool(principal_at(s)) != want]
    bad += [f"앞의 검사가 실어 둔 사람 {'이다' if want else '이 아니다'}: {s}" for s, fam, want in HELD if attached(s, fam) != want]
    bad += [f"로그인 전에 쓰는 주소 {'다' if want else '가 아니다'}: {s}" for s, want in BEFORE if pre_login(s) != want]
    bad += [f"오류 화면 {'이다' if want else '이 아니다'}: {s}" for s, want in ERRORS if bool(_error_page(s)) != want]
    bad += [f"설명글 자리 {want}: {_doc_lines(ls)} {ls}" for ls, want in DOCS if _doc_lines(ls) != want]
    td = tmpdir.make("ca_role_")
    for name, files in SRC.items():
        for rel, text in files.items():
            p = td / "src" / name / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "cli.py"), "analyze", str(td / "src"), "--out", str(td / "o"), "--workers", "2"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode or "Traceback" in r.stdout + r.stderr:
        print(r.stdout[-1500:], r.stderr[-1500:])
        return 1
    rows = [c for f in ("candidates.json", "authz_inventory.json") for c in json.loads((td / "o" / f).read_text(encoding="utf-8")) if c.get("type") == "AUTHZ"]
    seen = {f"{c['repo'].split('/')[-1]} {c['entry']['path']}": bool(c["facts"]["role_checks"]) for c in rows}
    bad += [f"역할까지 보는 확인 {'이다' if want else '이 아니다'}: {k} → {seen.get(k)}" for k, want in ROLE_SEEN.items() if seen.get(k) != want]
    rows = {c["entry"]["path"].strip("/"): c for c in rows if f"{c['repo'].split('/')[-1]} {c['entry']['path']}" not in ROLE_SEEN}
    want = {"bad/mail.jsp", "bad/reports/{id}", "ok/reports/{id}", "bad/reports/<int:report_id>", "ok/reports/<int:report_id>", "bad/notes/:id", "ok/notes/:id"}
    if set(rows) != want:
        bad.append(f"주소가 다르다: {sorted(rows)}")
    for path, c in rows.items():
        said = " ".join(c.get("flags") or [])
        if path.startswith("bad/") != ("소유자 비교는 보이지 않음" in said or "IDOR 후보" in said):
            bad.append(f"{c['repo']} {path} {c['priority']} {c['score']}: {said[:200]}")
    print("\n".join(bad))
    print(f"역할·로그인만 보는 것과 본인 확인: {len(rows) + sum(map(len, (ROLE_SEEN, ROLE_ONLY, ANSWER, WHO, HELD, BEFORE, ERRORS, DOCS)))}개 가운데 틀린 것 {len(bad)}")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
