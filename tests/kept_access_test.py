"""고친 코드의 로그인 · 역할 · 주인 확인을 제대로 읽는가. 확인을 하나 빠뜨린 쌍둥이는 그대로 물어야 한다 (모두 지어낸 코드다).

  Jenkins   주소에 적힌 항목의 권한(@AncestorInPath 의 hasPermission) · 문장 하나로 막는 checkPermission
  함정      항목이 없을 때를 빠뜨린 확인 · 답을 보지 않는 hasPermission · 적기만 하는 확인 · 바꾸고 나서 하는 확인 · 로그인만 하면 지나가는 역할 확인
  담아 둔 사람  앞 함수가 주소의 번호로 찾아 담은 req.user 는 로그인한 사람이 아니다 (Express · gin)
  한 줄 함수  본문을 한 줄에 다 적은 처리 함수는 문장마다 나눠 읽는다
  있는지만    기록이 없거나 로그인하지 않았으면 돌려보내는 것은 주인 확인이 아니다
  아무 단체  회원 표에서 역할만 묻고 어느 단체인지는 묻지 않는 확인 (Node · Rails · Laravel)
  줄 모양    조건을 다음 줄에 적은 찾기도 한 줄에 적은 것과 같다 (Django)
  Django    데코레이터가 찾아 주는 단체 · 관리자만 지나가는 데코레이터 · 한 메서드에만 거는 표시 · **kwargs 로 받는 주소 값 · 화면에 보여 주기만 하는 역할

  python tests/kept_access_test.py
"""
import contextlib
import io
import json
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import tmpdir  # noqa: E402
from analyzer.code import run  # noqa: E402

SRC = {
    "plug": {
        "pom.xml": "<project><parent><groupId>org.jenkins-ci.plugins</groupId><artifactId>plugin</artifactId></parent><artifactId>plug</artifactId></project>\n",
        "src/main/java/plug/Board.java": """package plug;

import hudson.Extension;
import hudson.model.Descriptor;
import hudson.model.Item;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import jenkins.model.Jenkins;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.interceptor.RequirePOST;

public class Board {
    @Extension
    public static class DescriptorImpl extends Descriptor<Board> {
        @RequirePOST
        public ListBoxModel doFillOwnedItems(@AncestorInPath Item item, @QueryParameter String credentialsId) {
            ListBoxModel model = new ListBoxModel();
            if (item == null || !item.hasPermission(Item.CONFIGURE)) {
                return model;
            }
            for (Team t : Teams.lookup(item, credentialsId).teams()) {
                model.add(t.name(), t.id());
            }
            return model;
        }

        @RequirePOST
        public ListBoxModel doFillSeenItems(@AncestorInPath Item item, @QueryParameter String credentialsId) {
            ListBoxModel model = new ListBoxModel();
            if (item == null || !item.hasPermission(Item.READ)) {
                return model;
            }
            for (Team t : Teams.lookup(item, credentialsId).teams()) {
                model.add(t.name(), t.id());
            }
            return model;
        }

        @RequirePOST
        public FormValidation doRemoveAdmin(@QueryParameter String endpoint, @QueryParameter String teamId) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            Teams.deleteById(teamId);
            return FormValidation.ok(endpoint);
        }

        @RequirePOST
        public FormValidation doRemoveOpen(@QueryParameter String endpoint, @QueryParameter String teamId) {
            Teams.deleteById(teamId);
            return FormValidation.ok(endpoint);
        }

        @RequirePOST
        public ListBoxModel doFillEitherItems(@AncestorInPath Item item, @QueryParameter String credentialsId) {
            ListBoxModel model = new ListBoxModel();
            if (item == null && !Jenkins.get().hasPermission(Jenkins.ADMINISTER) || item != null && !item.hasPermission(Item.CONFIGURE)) {
                return model;
            }
            for (Team t : Teams.lookup(item, credentialsId).teams()) {
                model.add(t.name(), t.id());
            }
            return model;
        }

        @RequirePOST
        public ListBoxModel doFillGapItems(@AncestorInPath Item item, @QueryParameter String credentialsId) {
            ListBoxModel model = new ListBoxModel();
            if (item != null && !item.hasPermission(Item.CONFIGURE)) {
                return model;
            }
            for (Team t : Teams.lookup(item, credentialsId).teams()) {
                model.add(t.name(), t.id());
            }
            return model;
        }

        @RequirePOST
        public ListBoxModel doFillUnheardItems(@AncestorInPath Item item, @QueryParameter String credentialsId) {
            ListBoxModel model = new ListBoxModel();
            item.hasPermission(Item.CONFIGURE);
            for (Team t : Teams.lookup(item, credentialsId).teams()) {
                model.add(t.name(), t.id());
            }
            return model;
        }

        @RequirePOST
        public FormValidation doRemoveLogged(@AncestorInPath Item item, @QueryParameter String teamId) {
            if (!item.hasPermission(Item.CONFIGURE)) {
                System.err.println("no right for " + teamId);
            }
            Teams.deleteById(teamId);
            return FormValidation.ok();
        }

        @RequirePOST
        public FormValidation doRemoveLate(@AncestorInPath Item item, @QueryParameter String teamId) {
            Teams.deleteById(teamId);
            item.checkPermission(Item.CONFIGURE);
            return FormValidation.ok();
        }
    }
}
""",
    },
    "school": {
        "requirements.txt": "django\n",
        "school/urls.py": """from django.urls import path
from . import views

urlpatterns = [
    path("own/<int:org_id>/lessons", views.own_lessons),
    path("raw/<int:org_id>/lessons", views.raw_lessons),
    path("staff/<int:lesson_id>/drop", views.staff_drop),
    path("any/<int:lesson_id>/drop", views.any_drop),
    path("shown/<int:lesson_id>/page", views.shown_page),
    path("half/<int:lesson_id>", views.HalfView.as_view()),
    path("noted/<int:org_id>/lessons", views.noted_lessons),
    path("first/<int:org_id>/lessons", views.first_lessons),
    path("logged/<int:lesson_id>/drop", views.logged_drop),
    path("ranked/<int:org_id>/drop", views.ranked_drop),
    path("elsewhere/<int:org_id>/drop", views.elsewhere_drop),
    path("told/<int:org_id>/drop", views.told_drop),
]
""",
        "school/models.py": """from django.db import models


class Org(models.Model):
    name = models.TextField()


class Membership(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE, related_name="memberships")
    org = models.ForeignKey(Org, on_delete=models.CASCADE)
    role = models.TextField()


class Lesson(models.Model):
    org = models.ForeignKey(Org, on_delete=models.CASCADE)
    title = models.TextField()
""",
        "school/gates.py": """from functools import wraps

from django.http import HttpResponseForbidden, JsonResponse

from .models import Membership


def ranked(roles):
    def deco(view):
        @wraps(view)
        def inner(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return JsonResponse({"error": "login"}, status=401)
            if not Membership.objects.filter(user=request.user, org=kwargs["org_id"], role__in=roles).exists():
                return JsonResponse({"error": "no"}, status=403)
            return view(request, *args, **kwargs)
        return inner
    return deco


def ranked_somewhere(roles):
    def deco(view):
        @wraps(view)
        def inner(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return JsonResponse({"error": "login"}, status=401)
            if not Membership.objects.filter(user=request.user, role__in=roles).exists():
                return JsonResponse({"error": "no"}, status=403)
            return view(request, *args, **kwargs)
        return inner
    return deco


def ranked_as_told(roles):
    def deco(view):
        @wraps(view)
        def inner(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return JsonResponse({"error": "login"}, status=401)
            if not Membership.objects.filter(user=request.user, org=request.POST["org"], role__in=roles).exists():
                return JsonResponse({"error": "no"}, status=403)
            return view(request, *args, **kwargs)
        return inner
    return deco


def member_only(view):
    @wraps(view)
    def inner(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return HttpResponseForbidden()
        if not request.user.is_superuser:
            if not Membership.objects.filter(user=request.user, org_id=kwargs["org_id"]).exists():
                return HttpResponseForbidden()
        return view(request, *args, **kwargs)
    return inner


def noted_member(view):
    @wraps(view)
    def inner(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return HttpResponseForbidden()
        if not request.user.is_superuser:
            if not Membership.objects.filter(user=request.user, org_id=kwargs["org_id"]).exists():
                print("not a member", request.user.id)
        return view(request, *args, **kwargs)
    return inner


def some_member(view):
    @wraps(view)
    def inner(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return HttpResponseForbidden()
        if not request.user.is_superuser:
            if not Membership.objects.filter(user=request.user).exists():
                return HttpResponseForbidden()
        return view(request, *args, **kwargs)
    return inner


def staff_or_logged(view):
    @wraps(view)
    def inner(request, *args, **kwargs):
        if not request.user.is_authenticated and not request.user.is_staff:
            return HttpResponseForbidden()
        return view(request, *args, **kwargs)
    return inner


def staff_only(view):
    @wraps(view)
    def inner(request, *args, **kwargs):
        if not request.user.is_authenticated or not request.user.is_staff:
            return HttpResponseForbidden()
        return view(request, *args, **kwargs)
    return inner
""",
        "school/views.py": """from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils.decorators import method_decorator
from django.views import View

from .gates import member_only, noted_member, ranked, ranked_as_told, ranked_somewhere, some_member, staff_only, staff_or_logged
from .models import Lesson


@member_only
def own_lessons(request, org_id):
    return JsonResponse({"rows": list(Lesson.objects.filter(org_id=org_id).values())})


@noted_member
def noted_lessons(request, org_id):
    return JsonResponse({"rows": list(Lesson.objects.filter(org_id=org_id).values())})


@some_member
def first_lessons(request, org_id):
    return JsonResponse({"rows": list(Lesson.objects.filter(org_id=org_id).values())})


@ranked(["owner", "editor"])
def ranked_drop(request, org_id):
    Lesson.objects.filter(org_id=org_id).delete()
    return HttpResponse()


@ranked_somewhere(["owner", "editor"])
def elsewhere_drop(request, org_id):
    Lesson.objects.filter(org_id=org_id).delete()
    return HttpResponse()


@ranked_as_told(["owner", "editor"])
def told_drop(request, org_id):
    Lesson.objects.filter(org_id=org_id).delete()
    return HttpResponse()


@staff_or_logged
def logged_drop(request, lesson_id):
    Lesson.objects.filter(id=lesson_id).delete()
    return HttpResponse()


@login_required
def raw_lessons(request, org_id):
    return JsonResponse({"rows": list(Lesson.objects.filter(org_id=org_id).values())})


@staff_only
def staff_drop(request, lesson_id):
    Lesson.objects.filter(id=lesson_id).delete()
    return HttpResponse()


@login_required
def any_drop(request, lesson_id):
    Lesson.objects.filter(id=lesson_id).delete()
    return HttpResponse()


@login_required
def shown_page(request, **kwargs):
    lesson = Lesson.objects.get(id=kwargs["lesson_id"])
    return render(request, "page.html", {"lesson": lesson, "is_admin": request.user.is_superuser, "me": getattr(request.user, "id", None)})


@method_decorator(login_required, name="dispatch")
@method_decorator(staff_only, name="post")
class HalfView(View):
    def get(self, request, lesson_id):
        return JsonResponse({"title": Lesson.objects.get(id=lesson_id).title})

    def post(self, request, lesson_id):
        Lesson.objects.filter(id=lesson_id).delete()
        return HttpResponse()
""",
    },
    "node": {
        "package.json": """{"name":"node","dependencies":{"express":"4","@prisma/client":"5"}}
""",
        "app.js": """const express = require('express');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const app = express();
app.use(express.json());
const login = (req, res, next) => {
  if (!req.session || !req.session.user) return res.status(401).end();
  req.user = req.session.user;
  next();
};
const rank = (roles) => async (req, res, next) => {
  const m = await prisma.member.findFirst({ where: { userId: req.user.id, orgId: req.params.orgId, role: { in: roles } } });
  if (!m) return res.status(403).json({ error: 'no' });
  next();
};
const rankAny = (roles) => async (req, res, next) => {
  const m = await prisma.member.findFirst({ where: { userId: req.user.id, role: { in: roles } } });
  if (!m) return res.status(403).json({ error: 'no' });
  next();
};
app.delete('/a/:orgId', login, rank(['admin']), async (req, res) => {
  await prisma.org.delete({ where: { id: req.params.orgId } });
  res.end();
});
app.delete('/b/:orgId', login, rankAny(['admin']), async (req, res) => {
  await prisma.org.delete({ where: { id: req.params.orgId } });
  res.end();
});
app.listen(1);
""",
    },
    "rails": {
        "Gemfile": """gem 'rails'
gem 'devise'
""",
        "config/routes.rb": """Rails.application.routes.draw do
  resources :orgs, only: [:destroy]
  resources :teams, only: [:destroy]
end
""",
        "app/controllers/orgs_controller.rb": """class OrgsController < ApplicationController
  before_action :authenticate_user!
  before_action :only_editors

  def destroy
    Org.find(params[:id]).destroy
    head :ok
  end

  private

  def only_editors
    head :forbidden unless Membership.exists?(user_id: current_user.id, org_id: params[:id], role: %w[admin editor])
  end
end
""",
        "app/controllers/teams_controller.rb": """class TeamsController < ApplicationController
  before_action :authenticate_user!
  before_action :only_editors

  def destroy
    Team.find(params[:id]).destroy
    head :ok
  end

  private

  def only_editors
    head :forbidden unless Membership.exists?(user_id: current_user.id, role: %w[admin editor])
  end
end
""",
    },
    "lara": {
        "composer.json": """{"require":{"laravel/framework":"^11"}}
""",
        "routes/web.php": """<?php
use App\\Http\\Controllers\\OrgController;
use App\\Http\\Middleware\\Rank;
use App\\Http\\Middleware\\RankAny;
Route::delete('/orgs/{orgId}', [OrgController::class, 'destroy'])->middleware(['auth', Rank::class]);
Route::delete('/teams/{orgId}', [OrgController::class, 'drop'])->middleware(['auth', RankAny::class]);
""",
        "app/Http/Middleware/Rank.php": """<?php
namespace App\\Http\\Middleware;
use App\\Models\\Member;
use Closure;
use Illuminate\\Http\\Request;
class Rank {
    public function handle(Request $request, Closure $next) {
        if (!Member::where('user_id', $request->user()->id)->where('org_id', $request->route('orgId'))->whereIn('role', ['admin', 'editor'])->exists()) {
            abort(403);
        }
        return $next($request);
    }
}
""",
        "app/Http/Middleware/RankAny.php": """<?php
namespace App\\Http\\Middleware;
use App\\Models\\Member;
use Closure;
use Illuminate\\Http\\Request;
class RankAny {
    public function handle(Request $request, Closure $next) {
        if (!Member::where('user_id', $request->user()->id)->whereIn('role', ['admin', 'editor'])->exists()) {
            abort(403);
        }
        return $next($request);
    }
}
""",
        "app/Http/Controllers/OrgController.php": """<?php
namespace App\\Http\\Controllers;
use App\\Models\\Org;
class OrgController extends Controller {
    public function destroy($orgId) { Org::where('id', $orgId)->delete(); return response()->noContent(); }
    public function drop($orgId) { Org::where('id', $orgId)->delete(); return response()->noContent(); }
}
""",
    },
    "loads": {
        "package.json": """{"name":"x","dependencies":{"express":"4","mongoose":"8"}}
""",
        "app.js": """const express = require('express');
const { User, Order } = require('./models');
const app = express();
const load = async (req, res, next) => {
  req.user = await User.findById(req.params.id);
  next();
};
const login = (req, res, next) => {
  if (!req.session.user) return res.status(401).end();
  req.user = req.session.user;
  next();
};
app.post('/a/:id', load, async (req, res) => {
  if (!req.user) return res.status(404).end();
  await Order.deleteMany({ buyer: req.params.id });
  res.end();
});
app.post('/b/:id', login, async (req, res) => {
  if (req.user.id !== req.params.id) return res.status(403).end();
  await Order.deleteMany({ buyer: req.params.id });
  res.end();
});
app.listen(1);
""",
    },
    "loadgo": {
        "go.mod": """module g

go 1.21

require github.com/gin-gonic/gin v1.9.0
""",
        "main.go": """package main

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
)

var db *sql.DB

func load() gin.HandlerFunc {
	return func(c *gin.Context) {
		var name string
		db.QueryRow("SELECT name FROM users WHERE id = ?", c.Param("id")).Scan(&name)
		c.Set("user", name)
		c.Next()
	}
}

func drop(c *gin.Context) {
	u, ok := c.Get("user")
	if !ok {
		c.Status(http.StatusNotFound)
		return
	}
	db.Exec("DELETE FROM orders WHERE owner = ?", u)
	c.Status(http.StatusOK)
}

func main() {
	r := gin.New()
	r.POST("/d/:id", load(), drop)
	r.Run()
}
""",
    },
    "short": {
        "package.json": """{"name":"x","dependencies":{"express":"4","mongoose":"8"}}
""",
        "app.js": """const express = require('express');
const { Note } = require('./models');
const app = express();
const login = (req, res, next) => { if (!req.session.user) return res.status(401).end(); req.user = req.session.user; next(); };
app.delete('/e/:id', login, async (req, res) => { if (!req.user) return res.status(401).end(); await Note.deleteOne({ _id: req.params.id }); res.end(); });
app.delete('/f/:id', login, async (req, res) => { if (!req.user) return res.status(401).end(); await Note.deleteOne({ _id: req.params.id, owner: req.user.id }); res.end(); });
app.delete('/g/:id', login, async (req, res) => { const n = await Note.findById(req.params.id); if (!n || n.owner !== req.user.id) return res.status(403).end(); await n.deleteOne(); res.end(); });
app.listen(1);
""",
    },
    "there": {
        "package.json": """{"name":"x","dependencies":{"express":"4","mongoose":"8"}}
""",
        "app.js": """const express = require('express');
const { Note, Member } = require('./models');
const notes = require('./notes');
const app = express();
const login = (req, res, next) => {
  if (!req.session.user) return res.status(401).end();
  req.user = req.session.user;
  next();
};
app.delete('/h/:id', login, async (req, res) => {
  const note = await Note.findById(req.params.id);
  if (!note || !req.user.id) return res.status(403).end();
  await note.deleteOne();
  res.end();
});
app.delete('/i/:orgId', login, async (req, res) => {
  const member = await Member.findOne({ org: req.params.orgId, user: req.user.id });
  if (!member || !req.user.id) return res.status(403).end();
  await Note.deleteMany({ org: req.params.orgId });
  res.end();
});
app.delete('/j/:id', login, async (req, res) => {
  const wanted = { _id: req.params.id };
  wanted.owner = req.user.id;
  const note = await Note.findOne(wanted);
  if (!note || !req.user) return res.status(404).end();
  await note.deleteOne();
  res.end();
});
app.delete('/k/:id', login, async (req, res) => {
  const note = await notes.pull(req.params.id);
  if (!note || !req.user) return res.status(404).end();
  await note.deleteOne();
  res.end();
});
app.listen(1);
""",
        "notes.js": """const { Note } = require('./models');
const { currentUser } = require('./who');
exports.pull = async (id) => Note.findOne({ _id: id, owner: currentUser().id });
""",
    },
    "desk": {
        "requirements.txt": "django\n",
        "manage.py": "import os\n",
        "taskManager/models.py": """from django.db import models


class Project(models.Model):
    owner = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    title = models.CharField(max_length=10)
""",
        "taskManager/urls.py": """from django.urls import path

from . import views

urlpatterns = [
    path("one", views.one), path("two", views.two), path("three", views.three), path("nine", views.nine),
    path("four", views.four), path("seven", views.seven), path("eight", views.eight),
    path("manage_groups", views.groups), path("manage_groups2", views.groups2),
]
""",
        "taskManager/views.py": """from django.contrib.auth.decorators import login_required
from django.http import JsonResponse

from .models import Project


@login_required
def one(request):
    rows = Project.objects.filter(owner=request.user.id).order_by("title")
    return JsonResponse({"rows": list(rows.values())})


@login_required
def two(request):
    rows = Project.objects.filter(
        owner=request.user.id).order_by("title")
    return JsonResponse({"rows": list(rows.values())})


@login_required
def three(request):
    rows = Project.objects.filter(
        title=request.GET["t"],
        owner=request.user.id,
    )
    return JsonResponse({"rows": list(rows.values())})


@login_required
def nine(request):
    rows = Project.objects.filter(
        # 내 것만
        owner=request.user,
        title__in=request.GET.getlist("t"),
    ).order_by("title")
    return JsonResponse({"rows": list(rows.values())})


@login_required
def four(request):
    rows = Project.objects.filter(
        title=request.GET["t"],
    )
    log(
        rows,
        who=request.user.id,
    )
    return JsonResponse({"rows": list(rows.values())})


@login_required
def seven(request):
    rows = Project.objects.filter(title=request.GET["t"]).exclude(
        owner=request.user)
    return JsonResponse({"rows": list(rows.values())})


@login_required
def eight(request):
    rows = Project.objects.filter(title=request.GET["t"])
    log(
        who=request.user.id, first=rows.get(1))
    return JsonResponse({"rows": list(rows.values())})


@login_required
def groups(request):
    if not request.user.groups.filter(name="admin_g").exists():
        return JsonResponse({}, status=403)
    Project.objects.filter(title=request.GET["t"]).delete()
    return JsonResponse({})


@login_required
def groups2(request):
    if not request.user.has_perm("can_change_group"):
        return JsonResponse({}, status=403)
    rows = Project.objects.filter(title=request.GET["t"])
    return JsonResponse({"rows": list(rows.values())})
""",
    },
}
# (저장소, 주소) → 남의 것을 다룰 수 있는지 물어야 하는가
WANT = {
    ("loads", "POST /a/:id"): True,                        # 앞 함수가 주소의 번호로 찾아 req.user 에 담았다. 있는지 보아도 로그인 확인이 아니다
    ("loads", "POST /b/:id"): False,
    ("loadgo", "POST /d/{id}"): True,
    ("short", "DELETE /e/:id"): True,                      # 한 줄에 다 적어도 앞 문장의 req.user 는 지우는 조건이 아니다
    ("short", "DELETE /f/:id"): False,
    ("short", "DELETE /g/:id"): False,
    ("there", "DELETE /h/:id"): True,                      # 기록이 없거나 로그인하지 않았으면: 누구의 것인지는 보지 않는다
    ("there", "DELETE /i/:orgId"): False,                  # 나와 단체로 함께 찾은 회원이면 있는지 보는 것이 확인이다
    ("there", "DELETE /j/:id"): False,
    ("there", "DELETE /k/:id"): False,
    ("desk", "ANY /one"): False,                           # 내 것만 보여 주는 화면. 폴더 이름이 taskManager 라서 관리 기능인지 묻는 자리다
    ("desk", "ANY /two"): False,
    ("desk", "ANY /three"): False,
    ("desk", "ANY /nine"): False,
    ("desk", "ANY /four"): True,                           # 로그인한 사람은 기록에만 적는다
    ("desk", "ANY /seven"): True,                          # 내 것만 빼고 보여 준다
    ("desk", "ANY /eight"): True,
    ("node", "DELETE /a/:orgId"): False,                   # 그 단체의 관리자인지 본다
    ("node", "DELETE /b/:orgId"): True,                    # 아무 단체에서나 관리자면 지나간다. 단체를 하나 만들면 누구나 관리자다
    ("rails", "DELETE /orgs/{id}"): False,
    ("rails", "DELETE /teams/{id}"): True,
    ("lara", "DELETE /orgs/{orgId}"): False,
    ("lara", "DELETE /teams/{orgId}"): True,
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/fillOwnedItems"): False,          # 그 항목을 고칠 수 있는 사람만
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/fillSeenItems"): True,            # 볼 수만 있어도 지나간다
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/removeAdmin"): False,
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/removeOpen"): True,
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/fillEitherItems"): False,         # 항목이 없을 때는 관리자만
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/fillGapItems"): True,             # 항목 없이 부르면 확인하지 않는다
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/fillUnheardItems"): True,         # 묻기만 하고 답을 보지 않는다
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/removeLogged"): True,             # 적기만 하고 이어 간다
    ("plug", "POST /descriptorByName/plug.DescriptorImpl/removeLate"): True,               # 지운 다음에 확인한다
    ("school", "ANY /noted/<int:org_id>/lessons"): True,                                   # 회원이 아니라고 적기만 한다
    ("school", "ANY /first/<int:org_id>/lessons"): True,                                   # 아무 단체의 회원이기만 하면 된다
    ("school", "ANY /logged/<int:lesson_id>/drop"): True,                                  # 로그인만 하면 지나간다
    ("school", "ANY /ranked/<int:org_id>/drop"): False,                                    # 그 단체에서 맡은 일까지 본다
    ("school", "ANY /elsewhere/<int:org_id>/drop"): True,                                  # 다른 단체에서 맡은 일이라도 지나간다
    ("school", "ANY /told/<int:org_id>/drop"): True,                                       # 주소의 단체가 아니라 본문에 적은 단체를 본다
    ("school", "ANY /own/<int:org_id>/lessons"): False,                                    # 데코레이터가 그 단체의 회원인지 본다
    ("school", "ANY /raw/<int:org_id>/lessons"): True,
    ("school", "ANY /staff/<int:lesson_id>/drop"): False,
    ("school", "ANY /any/<int:lesson_id>/drop"): True,
    ("school", "ANY /shown/<int:lesson_id>/page"): True,                                   # is_superuser 는 화면에 넘기기만 한다
    ("school", "GET /half/<int:lesson_id>"): True,                                         # staff_only 는 post 에만 걸었다
    ("school", "POST /half/<int:lesson_id>"): False,
}


def main() -> int:
    td = tmpdir.make("ca_kept_access_")
    for repo, files in SRC.items():
        for name, text in files.items():
            p = td / "src" / repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        run.analyze(td / "src", td / "out", workers=2)
    bad, got = [x for x in said.getvalue().splitlines() if any(w in x for w in ("실패", "건너뜀", "일부만", "[blind]"))], {}
    for f in ("candidates", "candidates_low", "authz_inventory"):
        for c in json.loads((td / "out" / f"{f}.json").read_text(encoding="utf-8")):
            if c.get("type") == "AUTHZ":
                got[(c["repo"], f"{c['entry']['method']} {c['entry']['path']}")] = f == "candidates", c["flags"]
    for at, asked in WANT.items():
        if at not in got:
            bad.append(f"{at}: 진입점이 없다. 있는 것: {sorted(got)}")
        elif got[at][0] != asked:
            bad.append(f"{at}: {'물어야 하는데 묻지 않는다' if asked else '막은 것인데 묻는다'} {got[at][1]}")
    print("\n".join(["실패:", *bad]) if bad else f"통과: 막은 주소 {sum(not v for v in WANT.values())}곳은 묻지 않고, 확인이 빠진 주소 {sum(WANT.values())}곳은 묻는다")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
