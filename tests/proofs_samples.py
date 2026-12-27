"""proofs_test 의 표본. 줄 끝 표시: `= omit` 값을 빼면 지나간다(후보가 나와야 한다) · `= held` 제대로 막는다(그 주소에는 인가 후보도 나오지 않는다)
표시가 없는 줄에서 omit 이 나오면 틀린 것이다. 표본은 이 시험을 위해 지어낸 것이다"""
SRC = {
    "node": {
        "package.json": '{"name":"n","dependencies":{"express":"4","sequelize":"6","bcryptjs":"2"}}',
        "models.js": """const { Sequelize, DataTypes } = require('sequelize');
const db = new Sequelize(process.env.DB);
exports.Share = db.define('share', { token: DataTypes.STRING, password: DataTypes.STRING, body: DataTypes.TEXT });
exports.Doc = db.define('doc', { version: DataTypes.INTEGER, body: DataTypes.TEXT });
exports.User = db.define('user', { password: DataTypes.STRING, email: DataTypes.STRING });
""",
        "app.js": """const express = require('express');
const bcrypt = require('bcryptjs');
const { Share, Doc, User } = require('./models');
const app = express();
app.use(express.json());

app.get('/s/:id', async (req, res) => {
  const share = await Share.findByPk(req.params.id);
  if (!share) return res.sendStatus(404);
  checkShareToken(share, req.query.token);
  res.json(share);
});
function checkShareToken(share, token) {
  if (token && token !== share.token) { //= omit
    throw new Error('Forbidden');
  }
}

app.get('/s2/:id', async (req, res) => { //= held
  const share = await Share.findByPk(req.params.id);
  if (!share) return res.sendStatus(404);
  if (req.query.token !== share.token) {
    return res.sendStatus(403);
  }
  res.json(share);
});

app.get('/s3/:id', async (req, res) => {
  const share = await Share.findByPk(req.params.id);
  const { token } = req.query;
  if (typeof token !== 'undefined') {
    if (token !== share.token) return res.sendStatus(403); //= omit
  }
  res.json(share);
});

app.get('/s4/:id', async (req, res) => { //= held
  const share = await Share.findByPk(req.params.id);
  const { token } = req.query;
  if (!token) return res.status(401).json({ error: 'token required' });
  if (token !== share.token) return res.sendStatus(403);
  res.json(share);
});

app.get('/s5/:id', async (req, res) => {
  const share = await Share.findByPk(req.params.id);
  const { token } = req.query;
  if (!token) return res.json(share);
  if (token !== share.token) return res.sendStatus(403); //= omit
  res.json(share);
});

app.post('/rooms/:id/open', async (req, res) => {
  const room = await Share.findByPk(req.params.id);
  if (req.body.password) {
    const ok = await bcrypt.compare(req.body.password, room.password);
    if (!ok) return res.sendStatus(403); //= omit
  }
  res.json({ body: room.body });
});

// 방에 암호가 걸려 있을 때만 묻는 것은 맞는 일이다
app.post('/rooms2/:id/open', async (req, res) => {
  const room = await Share.findByPk(req.params.id);
  if (room.password && req.body.password !== room.password) return res.sendStatus(403);
  res.json({ body: room.body });
});

// 다른 사람이 먼저 고쳤는지 보는 번호
app.put('/docs/:id', async (req, res) => {
  const doc = await Doc.findByPk(req.params.id);
  if (req.body.version && req.body.version !== doc.version) return res.status(409).json({ error: 'conflict' });
  await doc.update({ body: req.body.body });
  res.json(doc);
});
app.put('/docs2/:id', async (req, res) => {
  const doc = await Doc.findByPk(req.params.id);
  const tag = req.get('if-match');
  if (tag && tag !== etag(doc)) return res.sendStatus(412);
  await doc.update({ body: req.body.body });
  res.json(doc);
});

// 열쇠가 있으면 열쇠로, 없으면 로그인으로
function guard(req, res, next) {
  const key = req.get('x-api-key');
  if (key && key !== process.env.API_KEY) return res.sendStatus(401);
  if (!key && !req.session.user) return res.sendStatus(401);
  next();
}
app.get('/report', guard, async (req, res) => res.json(await Doc.findAll()));

function keyOnly(req, res, next) {
  const key = req.get('x-api-key');
  if (key && key !== process.env.API_KEY) return res.sendStatus(401); //= omit
  next();
}
app.get('/report2', keyOnly, async (req, res) => res.json(await Doc.findAll()));

// 로그인해도 되고 안 해도 되는 화면
async function maybeUser(req, res, next) {
  const token = req.get('authorization');
  if (token) {
    const user = verifyToken(token);
    if (!user) return res.sendStatus(401);
    req.user = user;
  }
  next();
}
app.get('/feed', maybeUser, async (req, res) => res.json(await Doc.findAll()));

// 암호를 바꿀 때 지금 암호를 적었을 때만 맞는지 본다
app.post('/me/password', requireLogin, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const me = await User.findByPk(req.session.userId);
  if (currentPassword && !bcrypt.compareSync(currentPassword, me.password)) { //= omit
    return res.status(403).send('wrong password');
  }
  await me.update({ password: bcrypt.hashSync(newPassword, 10) });
  res.sendStatus(204);
});
app.post('/me/password2', requireLogin, async (req, res) => {
  const { currentPassword, newPassword, confirmPassword } = req.body;
  const me = await User.findByPk(req.session.userId);
  if (confirmPassword && newPassword !== confirmPassword) return res.status(400).send('mismatch');
  if (!currentPassword || !bcrypt.compareSync(currentPassword, me.password)) return res.status(403).send('wrong password');
  await me.update({ password: bcrypt.hashSync(newPassword, 10) });
  res.sendStatus(204);
});

// 페이스북 웹훅의 등록 확인
app.get('/hook', (req, res) => {
  if (req.query['hub.verify_token'] === process.env.VERIFY_TOKEN) return res.send(req.query['hub.challenge']);
  res.sendStatus(403);
});
app.listen(3000);
""",
    },
    "ruby": {
        "Gemfile": "gem 'rails', '7.1'\n",
        "config/routes.rb": """Rails.application.routes.draw do
  get '/shares/:id', to: 'shares#show'
  get '/shares/:id/raw', to: 'shares#raw'
  get '/shares/:id/safe', to: 'shares#safe'
end
""",
        "app/controllers/shares_controller.rb": """class SharesController < ApplicationController
  def show
    share = Share.find(params[:id])
    if params[:token].present? && params[:token] != share.token #= omit
      head :forbidden
      return
    end
    render json: share
  end

  def raw
    share = Share.find(params[:id])
    return head(:forbidden) if params[:token] && params[:token] != share.token #= omit
    render plain: share.body
  end

  def safe #= held
    share = Share.find(params[:id])
    if params[:token].blank? || params[:token] != share.token
      return head(:forbidden)
    end
    render plain: share.body
  end
end
""",
        "app/models/share.rb": "class Share < ApplicationRecord\nend\n",
    },
    "laravel": {
        "composer.json": '{"require":{"laravel/framework":"^10"}}',
        "routes/web.php": """<?php
use App\\Http\\Controllers\\ShareController;
Route::get('/share/{id}', [ShareController::class, 'show']);
Route::get('/share2/{id}', [ShareController::class, 'strict']);
Route::get('/share3/{id}', [ShareController::class, 'unless']);
Route::get('/share4/{id}', [ShareController::class, 'plain']);
""",
        "app/Models/Share.php": "<?php\nnamespace App\\Models;\nuse Illuminate\\Database\\Eloquent\\Model;\nclass Share extends Model { protected $fillable = ['token', 'pin']; }\n",
        "app/Http/Controllers/ShareController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Share;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Hash;
class ShareController extends Controller
{
    public function show(Request $request, $id)
    {
        $share = Share::findOrFail($id);
        abort_if($request->token && $request->token !== $share->token, 403); //= omit
        return $share;
    }

    public function strict(Request $request, $id) //= held
    {
        $share = Share::findOrFail($id);
        abort_unless($request->token === $share->token, 403);
        return $share;
    }

    public function unless(Request $request, $id) //= held
    {
        $share = Share::findOrFail($id);
        if (! $request->filled('pin') || ! Hash::check($request->input('pin'), $share->pin)) {
            abort(403);
        }
        return $share;
    }

    public function plain($id)
    {
        $share = Share::findOrFail($id);
        if (isset($_GET['pin']) && !password_verify($_GET['pin'], $share->pin)) { //= omit
            die('forbidden');
        }
        return $share;
    }
}
""",
    },
    "csharp": {
        "Shop.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>',
        "InvoiceController.cs": """using Microsoft.AspNetCore.Mvc;

namespace Shop;

[ApiController]
[Route("invoices")]
public class InvoiceController : ControllerBase
{
    private readonly ShopContext _db;
    public InvoiceController(ShopContext db) { _db = db; }

    [HttpGet("{id}")]
    public IActionResult Get(int id, [FromQuery] string? key)
    {
        var invoice = _db.Invoices.Find(id);
        if (!string.IsNullOrEmpty(key) && key != invoice.AccessKey) //= omit
        {
            return Forbid();
        }
        return Ok(invoice);
    }

    [HttpGet("{id}/safe")]
    public IActionResult Safe(int id, [FromQuery] string? key) //= held
    {
        var invoice = _db.Invoices.Find(id);
        if (string.IsNullOrEmpty(key) || key != invoice.AccessKey)
        {
            return Forbid();
        }
        return Ok(invoice);
    }
}
""",
        "Models.cs": "using Microsoft.EntityFrameworkCore;\nnamespace Shop;\npublic class Invoice { public int Id { get; set; } public string AccessKey { get; set; } }\npublic class ShopContext : DbContext { public DbSet<Invoice> Invoices { get; set; } }\n",
    },
    "kotlin": {
        "build.gradle.kts": 'dependencies { implementation("org.springframework.boot:spring-boot-starter-web") }\n',
        "src/main/kotlin/shop/TicketController.kt": """package shop

import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import org.springframework.web.server.ResponseStatusException

@RestController
class TicketController(private val tickets: TicketRepository) {
    @GetMapping("/tickets/{id}")
    fun show(@PathVariable id: Long, @RequestParam(required = false) key: String?): Ticket {
        val ticket = tickets.findById(id).orElseThrow()
        if (key != null && key != ticket.accessKey) { //= omit
            throw ResponseStatusException(HttpStatus.FORBIDDEN)
        }
        return ticket
    }

    @GetMapping("/tickets/{id}/safe")
    fun safe(@PathVariable id: Long, @RequestParam(required = false) key: String?): Ticket { //= held
        val ticket = tickets.findById(id).orElseThrow()
        if (key != ticket.accessKey) {
            throw ResponseStatusException(HttpStatus.FORBIDDEN)
        }
        return ticket
    }
}
""",
        "src/main/kotlin/shop/Ticket.kt": "package shop\nimport jakarta.persistence.*\n@Entity\nclass Ticket(@Id val id: Long, val accessKey: String, val seat: String)\n",
        "src/main/kotlin/shop/TicketRepository.kt": "package shop\nimport org.springframework.data.jpa.repository.JpaRepository\ninterface TicketRepository : JpaRepository<Ticket, Long>\n",
    },
    "java": {
        "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
        "src/main/java/a/KeyFilter.java": """package a;

import jakarta.servlet.*;
import jakarta.servlet.http.*;
import java.io.IOException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class KeyFilter extends OncePerRequestFilter {
    @Value("${internal.key}")
    private String internalKey;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws ServletException, IOException {
        String token = request.getHeader("X-Internal-Token");
        if (token != null && !token.equals(internalKey)) { //= omit
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        chain.doFilter(request, response);
    }
}
""",
        "src/main/java/a/JobController.java": """package a;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
public class JobController {
    private final JobRepository jobs;
    public JobController(JobRepository jobs) { this.jobs = jobs; }

    @GetMapping("/jobs/{id}")
    public ResponseEntity<Job> show(@PathVariable Long id, @RequestParam(required = false) String token) {
        Job job = jobs.findById(id).orElseThrow();
        if (token == null || token.isEmpty()) {
            return ResponseEntity.ok(job);
        }
        if (!token.equals(job.getShareToken())) { //= omit
            return ResponseEntity.status(403).build();
        }
        return ResponseEntity.ok(job);
    }

    @GetMapping("/jobs/{id}/safe")
    public ResponseEntity<Job> safe(@PathVariable Long id, @RequestParam String token) { //= held
        Job job = jobs.findById(id).orElseThrow();
        if (job.getShareToken().equals(token)) {
            return ResponseEntity.ok(job);
        }
        return ResponseEntity.status(403).build();
    }
}
""",
        "src/main/java/a/Job.java": "package a;\nimport jakarta.persistence.*;\n@Entity\npublic class Job { @Id Long id; String shareToken; public String getShareToken() { return shareToken; } }\n",
        "src/main/java/a/JobRepository.java": "package a;\nimport org.springframework.data.jpa.repository.JpaRepository;\npublic interface JobRepository extends JpaRepository<Job, Long> { }\n",
    },
    "django": {
        "requirements.txt": "django==5\n",
        "shop/urls.py": """from django.urls import path
from . import views
urlpatterns = [
    path("ticket/<int:pk>/", views.ticket),
    path("ticket2/<int:pk>/", views.ticket_safe),
    path("ticket3/<int:pk>/", views.ticket_either),
    path("list/", views.listing),
]
""",
        "shop/models.py": "from django.db import models\n\n\nclass Ticket(models.Model):\n    secret = models.CharField(max_length=40)\n    owner = models.ForeignKey('auth.User', on_delete=models.CASCADE)\n    seat = models.CharField(max_length=9)\n",
        "shop/views.py": """from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404
from django.utils.crypto import constant_time_compare
from .models import Ticket


def ticket(request, pk):
    t = get_object_or_404(Ticket, pk=pk)
    secret = request.GET.get("secret")
    if secret is not None and not constant_time_compare(secret, t.secret):  #= omit
        return HttpResponseForbidden()
    return JsonResponse({"seat": t.seat})


def ticket_safe(request, pk):  #= held
    t = get_object_or_404(Ticket, pk=pk)
    if not constant_time_compare(request.GET.get("secret", ""), t.secret):
        return HttpResponseForbidden()
    return JsonResponse({"seat": t.seat})


def ticket_either(request, pk):
    t = get_object_or_404(Ticket, pk=pk)
    secret = request.GET.get("secret")
    if secret and secret != t.secret:
        return HttpResponseForbidden()
    if not secret and t.owner_id != request.user.id:
        return HttpResponseForbidden()
    return JsonResponse({"seat": t.seat})


def listing(request):
    key = request.GET.get("sort_key")
    if key and key != "seat":
        return HttpResponseForbidden()
    return JsonResponse({"rows": list(Ticket.objects.order_by(key or "id").values("seat"))})
""",
        "manage.py": "import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'shop.settings')\n",
        "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\nINSTALLED_APPS = ['shop']\n",
    },
    "go": {
        "go.mod": "module links\n\ngo 1.21\n\nrequire github.com/go-chi/chi/v5 v5.0.0\n",
        "main.go": """package main

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

type Link struct {
	ID       string
	Password string
	Body     string
}

func open(w http.ResponseWriter, r *http.Request) {
	link := store.Find(chi.URLParam(r, "id"))
	if pw := r.URL.Query().Get("password"); pw != "" && pw != link.Password { //= omit
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	json.NewEncoder(w).Encode(link)
}

func openSafe(w http.ResponseWriter, r *http.Request) { //= held
	link := store.Find(chi.URLParam(r, "id"))
	pw := r.URL.Query().Get("password")
	if subtle.ConstantTimeCompare([]byte(pw), []byte(link.Password)) != 1 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	json.NewEncoder(w).Encode(link)
}

func main() {
	r := chi.NewRouter()
	r.Get("/l/{id}", open)
	r.Get("/l2/{id}", openSafe)
	http.ListenAndServe(":8080", r)
}
""",
    },
}
