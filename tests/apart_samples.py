"""apart_test.py 의 표본. 모두 지어낸 코드다

  school            로그인한 사람으로 거르는 조회가 보낸 번호와 묶여 있는 것과 아닌 것 (Django)
  node18 … java18   같은 물음을 Express · Laravel · Rails · gin · Spring 으로
  flask19 … java19  찾은 것과 나를 답에 나란히 싣는 것과 정말 조건에 넣는 것
  go23              내 것을 먼저 찾아 두고 쓰는 Go 의 여러 꼴 (gorm · sqlx)
  flask22           SQLAlchemy 2 의 execute(select(…)) · execute(delete(…))
  csharp25 … 25     나란히 싣는 것과 조건에 넣는 것을 ASP.NET · Kotlin · NestJS · tRPC · Symfony 로
  laravel27 … 27    나란히 싣는 다른 말투: 이어 부르는 with · header 다음의 body · 글에 끼워 넣기 · 기록 남기기 · 한 줄에 둘을 받기
  django28 … 28     내 것인지 물어 화면에 표시만 하는 것과 그 답으로 막는 것
  node29 … 30       내 것일 때만 값을 내주는 것과 표시만 달리하는 것
  java26 … 26       관리 기능에 단 표시가 로그인만 보는 것과 관리자인지 보는 것
"""
SRC = {
    "school": {
        "manage.py": """import os
""",
        "requirements.txt": """django
""",
        "school/models.py": """from django.db import models


class Org(models.Model):
    name = models.CharField(max_length=10)


class Member(models.Model):
    user = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    org = models.ForeignKey(Org, on_delete=models.CASCADE)
    role = models.CharField(max_length=10)


class Course(models.Model):
    org = models.ForeignKey(Org, on_delete=models.CASCADE)
    title = models.CharField(max_length=10)
""",
        "school/urls.py": """from django.urls import path
from . import views

urlpatterns = [
    path("a/<int:course_id>", views.a), path("b/<int:course_id>", views.b), path("c/<int:course_id>", views.c), path("d/<int:course_id>", views.d),
    path("e/<int:course_id>", views.CourseA.as_view()), path("f/<int:course_id>", views.CourseB.as_view()), path("i/<int:course_id>", views.i), path("j/<int:course_id>", views.j), path("k/<int:course_id>", views.k), path("l/<int:course_id>", views.l), path("m/<int:course_id>", views.m), path("n/<int:course_id>", views.n), path("o/<int:course_id>", views.Guarded.as_view()), path("p/<int:course_id>", views.Guarded2.as_view()), path("q/<int:course_id>", views.q), path("r/<int:course_id>", views.ByActive.as_view()), path("s/<int:course_id>", views.BySent.as_view()), path("t/<int:course_id>", views.ByDeep.as_view()), path("u/<int:course_id>", views.ByObject.as_view()), path("v/<int:course_id>", views.v), path("w/<int:course_id>", views.w), path("g/<int:course_id>", views.g), path("h/<int:course_id>", views.h),
]
""",
        "school/views.py": """from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import JsonResponse
from django.views.generic import DetailView, TemplateView

from .models import Course, Member


def shared(request):
    m = Member.objects.get(user=request.user, org_id=request.session["org"])
    return {"role": m.role}


def shared2(request):
    m = Member.objects.get(
        user=request.user,
        org_id=request.session["org"],
    )
    return {"role": m.role}


@login_required
def a(request, course_id):
    course = Course.objects.get(pk=course_id)
    return JsonResponse({"t": course.title, **shared(request)})


@login_required
def b(request, course_id):
    course = Course.objects.get(pk=course_id)
    return JsonResponse({"t": course.title, **shared2(request)})


@login_required
def c(request, course_id):
    m = Member.objects.get(user=request.user, org_id=request.session["org"])
    course = Course.objects.get(pk=course_id)
    return JsonResponse({"t": course.title, "role": m.role})


@login_required
def d(request, course_id):
    m = Member.objects.get(
        user=request.user,
        org_id=request.session["org"],
    )
    course = Course.objects.get(pk=course_id)
    return JsonResponse({"t": course.title, "role": m.role})


class BaseA(LoginRequiredMixin, TemplateView):
    template_name = "a.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        m = Member.objects.get(user=self.request.user, org_id=self.request.session["org"])
        context["role"] = m.role
        return context


class BaseB(LoginRequiredMixin, TemplateView):
    template_name = "a.html"

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        m = Member.objects.get(
            user=self.request.user,
            org_id=self.request.session["org"],
        )
        context["role"] = m.role
        return context


class CourseA(BaseA):
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        course = Course.objects.get(pk=self.kwargs["course_id"])
        context["title"] = course.title
        return context


class CourseB(BaseB):
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        course = Course.objects.get(pk=self.kwargs["course_id"])
        context["title"] = course.title
        return context


@login_required
def g(request, course_id):
    course = Course.objects.get(pk=course_id, org__member__user=request.user)
    return JsonResponse({"t": course.title, **shared(request)})


@login_required
def h(request, course_id):
    course = Course.objects.get(
        pk=course_id,
        org__member__user=request.user,
    )
    return JsonResponse({"t": course.title, **shared(request)})


@login_required
def i(request, course_id):
    m = Member.objects.get(user=request.user)
    course = Course.objects.get(pk=course_id)
    if course.org_id != m.org_id:
        return JsonResponse({}, status=403)
    return JsonResponse({"t": course.title})


@login_required
def j(request, course_id):
    orgs = Member.objects.filter(user=request.user).values_list("org_id", flat=True)
    course = Course.objects.filter(pk=course_id, org_id__in=orgs).first()
    return JsonResponse({"t": course.title})


@login_required
def k(request, course_id):
    course = Course.objects.get(pk=course_id)
    if not Member.objects.filter(user=request.user, org=course.org).exists():
        return JsonResponse({}, status=403)
    return JsonResponse({"t": course.title})


@login_required
def l(request, course_id):
    mine = set(Member.objects.filter(user=request.user).values_list("org__course__id", flat=True))
    if course_id not in mine:
        return JsonResponse({}, status=403)
    return JsonResponse({"t": Course.objects.get(pk=course_id).title})


def member_of(user, org):
    return Member.objects.filter(user=user, org=org).exists()


@login_required
def m(request, course_id):
    course = Course.objects.get(pk=course_id)
    if not member_of(request.user, course.org):
        return JsonResponse({}, status=403)
    return JsonResponse({"t": course.title})


@login_required
def n(request, course_id):
    org = Course.objects.get(pk=course_id).org
    m = Member.objects.filter(user=request.user, org=org).first()
    if m is None:
        return JsonResponse({}, status=403)
    return JsonResponse({"t": org.name})


class Guarded(LoginRequiredMixin, TemplateView):
    template_name = "a.html"

    def dispatch(self, request, *args, **kwargs):
        self.course = Course.objects.get(pk=kwargs["course_id"])
        if not Member.objects.filter(user=request.user, org=self.course.org).exists():
            return JsonResponse({}, status=403)
        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        return {"t": Course.objects.get(pk=self.kwargs["course_id"]).title}


class Guarded2(LoginRequiredMixin, TemplateView):
    template_name = "a.html"

    def get_member(self):
        return Member.objects.get(user=self.request.user, org=self.get_course().org)

    def get_course(self):
        return Course.objects.get(pk=self.kwargs["course_id"])

    def get_context_data(self, **kwargs):
        return {"t": self.get_course().title, "m": self.get_member().role}


@login_required
def q(request, course_id):
    seen = Member.objects.filter(user=request.user).count()
    Course.objects.filter(pk=course_id).delete()
    return JsonResponse({"n": seen})


class Base(LoginRequiredMixin, TemplateView):
    template_name = "a.html"

    def active_org(self):
        org = self.request.session.get("org")
        if org:
            return org
        return self.request.user.member_set.first().org_id

    def sent_org(self):
        return Course.objects.get(pk=self.kwargs["course_id"]).org_id

    def deep_org(self):
        return self.sent_org()


class ByActive(Base):
    def get_context_data(self, **kwargs):
        org = self.active_org()
        role = Member.objects.get(user=self.request.user, org_id=org).role
        return {"t": Course.objects.get(pk=self.kwargs["course_id"]).title, "role": role}


class BySent(Base):
    def get_context_data(self, **kwargs):
        org = self.sent_org()
        role = Member.objects.get(user=self.request.user, org_id=org).role
        return {"t": Course.objects.get(pk=self.kwargs["course_id"]).title, "role": role}


class ByDeep(Base):
    def get_context_data(self, **kwargs):
        org = self.deep_org()
        role = Member.objects.get(user=self.request.user, org_id=org).role
        return {"t": Course.objects.get(pk=self.kwargs["course_id"]).title, "role": role}


class ByObject(LoginRequiredMixin, DetailView):
    model = Course
    pk_url_kwarg = "course_id"

    def get_context_data(self, **kwargs):
        role = Member.objects.get(user=self.request.user, org=self.get_object().org).role
        return {"t": Course.objects.get(pk=self.kwargs["course_id"]).title, "role": role}


@login_required
def v(request, course_id):
    course = Course.objects.get(pk=course_id)
    if not course.org.member_set.filter(user=request.user).exists():
        return JsonResponse({}, status=403)
    return JsonResponse({"t": course.title})


@login_required
def w(request, course_id):
    course = Course.objects.get(pk=course_id)
    course.org.member_set.get(user=request.user)
    return JsonResponse({"t": course.title})
""",
    },
    "node18": {
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const app = express();

function auth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.KEY);
  } catch (e) {
    return res.status(401).end();
  }
  next();
}

app.delete('/a/:id', auth, async (req, res) => {
  const me = await prisma.member.findFirst({ where: { userId: req.user.id } });
  await prisma.report.delete({ where: { id: req.params.id } });
  res.json({ name: me.name });
});

app.delete('/b/:id', auth, async (req, res) => {
  const report = await prisma.report.findUnique({ where: { id: req.params.id } });
  const m = await prisma.member.findFirst({ where: { userId: req.user.id, teamId: report.teamId } });
  if (!m) return res.status(403).end();
  await prisma.report.delete({ where: { id: report.id } });
  res.end();
});

app.delete('/c/:id', auth, async (req, res) => {
  const me = await prisma.member.findFirst({ where: { userId: req.user.id } });
  const report = await prisma.report.findUnique({ where: { id: req.params.id } });
  if (report.teamId !== me.teamId) return res.status(403).end();
  await prisma.report.delete({ where: { id: report.id } });
  res.end();
});

app.delete('/d/:id', auth, async (req, res) => {
  const me = await prisma.member.findFirst({ where: { userId: req.user.id } });
  await prisma.report.deleteMany({ where: { id: req.params.id, teamId: me.teamId } });
  res.end();
});

app.delete('/e/:id', auth, async (req, res) => {
  const unread = await prisma.notice.count({
    where: { userId: req.user.id, read: false },
  });
  await prisma.report.delete({ where: { id: req.params.id } });
  res.json({ unread });
});
app.listen(1);
""",
        "package.json": """{"name":"node","dependencies":{"express":"4","@prisma/client":"5","jsonwebtoken":"9"}}
""",
    },
    "lara18": {
        "app/Http/Controllers/ReportController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Member;
use App\\Models\\Report;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;

class ReportController extends Controller
{
    public function a(Request $request, $id)
    {
        $me = Member::where('user_id', Auth::id())->first();
        Report::destroy($id);
        return ['name' => $me->name];
    }

    public function b(Request $request, $id)
    {
        $report = Report::findOrFail($id);
        $me = Member::where('user_id', Auth::id())->where('team_id', $report->team_id)->first();
        abort_if(!$me, 403);
        $report->delete();
        return [];
    }

    public function c(Request $request, $id)
    {
        $me = Member::where('user_id', Auth::id())->first();
        $report = Report::findOrFail($id);
        abort_if($report->team_id !== $me->team_id, 403);
        $report->delete();
        return [];
    }

    public function d(Request $request, $id)
    {
        $me = Member::where('user_id', Auth::id())->first();
        Report::where('id', $id)->where('team_id', $me->team_id)->delete();
        return [];
    }
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/api.php": """<?php
use App\\Http\\Controllers\\ReportController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::delete('/a/{id}', [ReportController::class, 'a']);
    Route::delete('/b/{id}', [ReportController::class, 'b']);
    Route::delete('/c/{id}', [ReportController::class, 'c']);
    Route::delete('/d/{id}', [ReportController::class, 'd']);
});
""",
    },
    "rails18": {
        "app/controllers/reports_controller.rb": """class ReportsController < ApplicationController
  before_action :authenticate_user!

  def a
    me = Member.find_by(user_id: current_user.id)
    Report.find(params[:id]).destroy
    render json: { name: me.name }
  end

  def b
    report = Report.find(params[:id])
    me = Member.find_by(user_id: current_user.id, team_id: report.team_id)
    return head :forbidden if me.nil?
    report.destroy
    head :ok
  end

  def c
    me = Member.find_by(user_id: current_user.id)
    report = Report.find(params[:id])
    return head :forbidden unless report.team_id == me.team_id
    report.destroy
    head :ok
  end

  def d
    me = Member.find_by(user_id: current_user.id)
    Report.find_by(id: params[:id], team_id: me.team_id).destroy
    head :ok
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  delete '/a/:id', to: 'reports#a'
  delete '/b/:id', to: 'reports#b'
  delete '/c/:id', to: 'reports#c'
  delete '/d/:id', to: 'reports#d'
end
""",
        "Gemfile": """source 'https://rubygems.org'
gem 'rails'
""",
    },
    "go18": {
        "go.mod": """module g

go 1.21

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type Member struct {
	ID     uint
	UserID uint
	TeamID uint
	Name   string
}

type Report struct {
	ID     uint
	TeamID uint
}

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("userID", uid)
		c.Next()
	}
}

func a(c *gin.Context) {
	var me Member
	db.Where("user_id = ?", c.GetUint("userID")).First(&me)
	db.Delete(&Report{}, c.Param("id"))
	c.JSON(200, me.Name)
}

func b(c *gin.Context) {
	var r Report
	db.First(&r, c.Param("id"))
	var me Member
	if err := db.Where("user_id = ? AND team_id = ?", c.GetUint("userID"), r.TeamID).First(&me).Error; err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Delete(&r)
	c.Status(200)
}

func d(c *gin.Context) {
	var me Member
	db.Where("user_id = ?", c.GetUint("userID")).First(&me)
	db.Where("id = ? AND team_id = ?", c.Param("id"), me.TeamID).Delete(&Report{})
	c.Status(200)
}

func main() {
	r := gin.Default()
	g := r.Group("/", Auth())
	g.DELETE("/a/:id", a)
	g.DELETE("/b/:id", b)
	g.DELETE("/d/:id", d)
	r.Run()
}
""",
    },
    "java18": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/C.java": """package x;

import java.security.Principal;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@PreAuthorize("isAuthenticated()")
public class C {
    private final MemberRepository members;
    private final ReportRepository reports;

    public C(MemberRepository members, ReportRepository reports) {
        this.members = members;
        this.reports = reports;
    }

    @DeleteMapping("/a/{id}")
    public String a(@PathVariable Long id, Principal principal) {
        Member me = members.findByUsername(principal.getName());
        reports.deleteById(id);
        return me.getName();
    }

    @DeleteMapping("/b/{id}")
    public void b(@PathVariable Long id, Principal principal) {
        Report report = reports.findById(id).orElseThrow();
        if (!members.existsByUsernameAndTeamId(principal.getName(), report.getTeamId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        reports.delete(report);
    }

    @DeleteMapping("/c/{id}")
    public void c(@PathVariable Long id, Principal principal) {
        Member me = members.findByUsername(principal.getName());
        Report report = reports.findById(id).orElseThrow();
        if (!report.getTeamId().equals(me.getTeamId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        reports.delete(report);
    }

    @DeleteMapping("/d/{id}")
    public void d(@PathVariable Long id, Principal principal) {
        Member me = members.findByUsername(principal.getName());
        reports.deleteByIdAndTeamId(id, me.getTeamId());
    }
}
""",
    },
    "flask19": {
        "app.py": """from flask import Flask, abort, jsonify, render_template
from flask_login import LoginManager, current_user, login_required
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
db = SQLAlchemy(app)
login_manager = LoginManager(app)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    total = db.Column(db.Integer)


@app.route("/a/<int:order_id>")
@login_required
def a(order_id):
    return render_template("order.html", order=Order.query.get(order_id), user=current_user)


@app.route("/b/<int:order_id>")
@login_required
def b(order_id):
    return jsonify({"total": Order.query.get(order_id).total, "me": current_user.id})


@app.route("/c/<int:order_id>")
@login_required
def c(order_id):
    return render_template(
        "order.html",
        order=Order.query.get(order_id),
        user=current_user,
    )


@app.route("/n/<int:order_id>")
@login_required
def n(order_id):
    return render_template("order.html", order=Order.query.filter_by(id=order_id, user_id=current_user.id).first(), user=current_user)


@app.route("/o/<int:order_id>")
@login_required
def o(order_id):
    if Order.query.get(order_id).user_id != current_user.id:
        abort(403)
    return jsonify({"total": Order.query.get(order_id).total})


@app.route("/p/<int:order_id>")
@login_required
def p(order_id):
    found = [x for x in Order.query.filter_by(id=order_id) if x.user_id == current_user.id]
    return jsonify([x.total for x in found])
""",
        "requirements.txt": """flask
flask-login
flask-sqlalchemy
""",
    },
    "django19": {
        "manage.py": """import os
""",
        "requirements.txt": """django
""",
        "shop/models.py": """from django.contrib.auth.models import User
from django.db import models


class Order(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    total = models.IntegerField()
""",
        "shop/urls.py": """from django.urls import path

from . import views

urlpatterns = [
    path("d/<int:pk>", views.d),
    path("e/<int:pk>", views.e),
    path("q/<int:pk>", views.q),
    path("r/<int:pk>", views.r),
    path("s/<int:pk>", views.s),
]
""",
        "shop/views.py": """from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import render

from .models import Order


@login_required
def d(request, pk):
    return render(request, "order.html", {"order": Order.objects.get(pk=pk), "user": request.user})


@login_required
def e(request, pk):
    context = {
        "order": Order.objects.get(pk=pk),
        "user": request.user,
    }
    return render(request, "order.html", context)


@login_required
def q(request, pk):
    return render(request, "order.html", {"order": Order.objects.get(pk=pk, user=request.user), "user": request.user})


@login_required
def r(request, pk):
    found = (Order.objects.filter(pk=pk) & Order.objects.filter(user=request.user)).first()
    return JsonResponse({"total": found.total})


@login_required
def s(request, pk):
    total = Order.objects.get(pk=pk).total if Order.objects.get(pk=pk).user == request.user else 0
    return JsonResponse({"total": total})
""",
    },
    "node19": {
        "app.js": """const express = require('express');
const jwt = require('jsonwebtoken');
const { PrismaClient } = require('@prisma/client');
const prisma = new PrismaClient();
const app = express();

function auth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization, process.env.KEY);
  } catch (e) {
    return res.status(401).end();
  }
  next();
}

app.get('/f/:id', auth, async (req, res) => {
  res.json({ order: await prisma.order.findUnique({ where: { id: req.params.id } }), me: req.user.id });
});

app.get('/g/:id', auth, async (req, res) => {
  const [order, user] = await Promise.all([
    prisma.order.findUnique({ where: { id: req.params.id } }),
    prisma.user.findUnique({ where: { id: req.user.id } }),
  ]);
  res.json({ order, name: user.name });
});

app.get('/h/:id', auth, async (req, res) => {
  const [order, user] = await Promise.all([prisma.order.findUnique({ where: { id: req.params.id } }), prisma.user.findUnique({ where: { id: req.user.id } })]);
  res.json({ order, name: user.name });
});

app.get('/t/:id', auth, async (req, res) => {
  const [order, user] = await Promise.all([
    prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } }),
    prisma.user.findUnique({ where: { id: req.user.id } }),
  ]);
  res.json({ order, name: user.name });
});

app.get('/u/:id', auth, async (req, res) => {
  const [order, user] = await Promise.all([
    prisma.order.findUnique({ where: { id: req.params.id } }),
    prisma.user.findUnique({ where: { id: req.user.id } }),
  ]);
  if (order.userId !== user.id) return res.status(403).end();
  res.json({ order });
});

app.get('/v/:id', auth, async (req, res) => {
  const mine = (await prisma.order.findUnique({ where: { id: req.params.id } })).userId === req.user.id;
  if (!mine) return res.status(403).end();
  res.json({ order: await prisma.order.findUnique({ where: { id: req.params.id } }) });
});
app.listen(1);
""",
        "package.json": """{"name":"node","dependencies":{"express":"4","@prisma/client":"5","jsonwebtoken":"9"}}
""",
    },
    "lara19": {
        "app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;

class OrderController extends Controller
{
    public function i(Request $request, $id)
    {
        return view('order', ['order' => Order::find($id), 'user' => Auth::user()]);
    }

    public function j(Request $request, $id)
    {
        return response()->json([
            'order' => Order::find($id),
            'user' => $request->user()->id,
        ]);
    }

    public function w(Request $request, $id)
    {
        return view('order', ['order' => Order::where('id', $id)->where('user_id', Auth::id())->first(), 'user' => Auth::user()]);
    }
}
""",
        "app/Models/Order.php": """<?php
namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
    protected $fillable = ['total'];
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/api.php": """<?php
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::get('/i/{id}', [OrderController::class, 'i']);
    Route::get('/j/{id}', [OrderController::class, 'j']);
    Route::get('/w/{id}', [OrderController::class, 'w']);
});
""",
    },
    "rails19": {
        "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :authenticate_user!

  def k
    render json: { order: Order.find(params[:id]), user: current_user.id }
  end

  def x
    render json: { order: current_user.orders.find(params[:id]), user: current_user.id }
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  get '/k/:id', to: 'orders#k'
  get '/x/:id', to: 'orders#x'
end
""",
        "Gemfile": """source 'https://rubygems.org'
gem 'rails'
""",
    },
    "go19": {
        "go.mod": """module g

go 1.21

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

var db *gorm.DB

type Order struct {
	ID     uint
	UserID uint
	Total  int
}

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("userID", uid)
		c.Next()
	}
}

func find(id string) Order {
	var o Order
	db.First(&o, "id = ?", id)
	return o
}

func m(c *gin.Context) {
	c.JSON(200, gin.H{"order": find(c.Param("id")), "me": c.GetUint("userID")})
}

func z(c *gin.Context) {
	var o Order
	db.First(&o, "id = ? AND user_id = ?", c.Param("id"), c.GetUint("userID"))
	c.JSON(200, gin.H{"order": o, "me": c.GetUint("userID")})
}

func main() {
	r := gin.Default()
	g := r.Group("/", Auth())
	g.GET("/m/:id", m)
	g.GET("/z/:id", z)
	r.Run()
}
""",
    },
    "java19": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/C.java": """package x;

import java.security.Principal;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@PreAuthorize("isAuthenticated()")
public class C {
    private final OrderRepository orders;

    public C(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/l/{id}")
    public Map<String, Object> l(@PathVariable Long id, Principal principal) {
        return Map.of("order", orders.findById(id).orElseThrow(), "me", principal.getName());
    }

    @GetMapping("/y/{id}")
    public Map<String, Object> y(@PathVariable Long id, Principal principal) {
        return Map.of("order", orders.findByIdAndUsername(id, principal.getName()).orElseThrow(), "me", principal.getName());
    }
}
""",
    },
    "go23": {
        "go.mod": """module g

go 1.21

require (
	github.com/gin-gonic/gin v1.9.0
	gorm.io/gorm v1.25.0
	github.com/jmoiron/sqlx v1.3.5
)
""",
        "main.go": """package main

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

var db *gorm.DB
var sq *sqlx.DB

type Member struct {
	ID     uint
	UserID uint
	TeamID uint
	Name   string
}

type Report struct {
	ID     uint
	TeamID uint
}

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("userID", uid)
		c.Next()
	}
}

func ao(c *gin.Context) {
	var me Member
	db.Where("user_id = ?", c.GetUint("userID")).First(&me)
	db.Delete(&Report{}, c.Param("id"))
	c.JSON(200, me.Name)
}

func bc(c *gin.Context) {
	var me Member
	db.Where("user_id = ?", c.GetUint("userID")).First(&me)
	db.Where("id = ? AND team_id = ?", c.Param("id"), me.TeamID).Delete(&Report{})
	c.Status(200)
}

func cc(c *gin.Context) {
	var me Member
	if err := db.Where("user_id = ?", c.GetUint("userID")).First(&me).Error; err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	var r Report
	if err := db.First(&r, c.Param("id")).Error; err != nil {
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	if r.TeamID != me.TeamID {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Delete(&r)
	c.Status(200)
}

func do(c *gin.Context) {
	var me Member
	sq.Get(&me, "SELECT * FROM members WHERE user_id = $1", c.GetUint("userID"))
	sq.Exec("DELETE FROM reports WHERE id = $1", c.Param("id"))
	c.JSON(200, me.Name)
}

func ec(c *gin.Context) {
	var me Member
	sq.Get(&me, "SELECT * FROM members WHERE user_id = $1", c.GetUint("userID"))
	sq.Exec("DELETE FROM reports WHERE id = $1 AND team_id = $2", c.Param("id"), me.TeamID)
	c.Status(200)
}

func byUser(uid uint) (Member, error) {
	var m Member
	err := db.Where("user_id = ?", uid).First(&m).Error
	return m, err
}

func fo(c *gin.Context) {
	me, err := byUser(c.GetUint("userID"))
	if err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Delete(&Report{}, c.Param("id"))
	c.JSON(200, me.Name)
}

func gc(c *gin.Context) {
	me, err := byUser(c.GetUint("userID"))
	if err != nil {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Where("id = ? AND team_id = ?", c.Param("id"), me.TeamID).Delete(&Report{})
	c.Status(200)
}

func hc(c *gin.Context) {
	uid := c.GetUint("userID")
	var r Report
	db.First(&r, c.Param("id"))
	var n int64
	db.Model(&Member{}).Where("user_id = ? AND team_id = ?", uid, r.TeamID).Count(&n)
	if n == 0 {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	db.Delete(&r)
	c.Status(200)
}

func io(c *gin.Context) {
	uid := c.GetUint("userID")
	var n int64
	db.Model(&Member{}).Where("user_id = ?", uid).Count(&n)
	db.Delete(&Report{}, c.Param("id"))
	c.JSON(200, n)
}

func main() {
	r := gin.Default()
	g := r.Group("/", Auth())
	g.DELETE("/ao/:id", ao)
	g.DELETE("/bc/:id", bc)
	g.DELETE("/cc/:id", cc)
	g.DELETE("/do/:id", do)
	g.DELETE("/ec/:id", ec)
	g.DELETE("/fo/:id", fo)
	g.DELETE("/gc/:id", gc)
	g.DELETE("/hc/:id", hc)
	g.DELETE("/io/:id", io)
	r.Run()
}
""",
    },
    "flask22": {
        "app.py": """from flask import Flask, abort, jsonify
from flask_login import LoginManager, current_user, login_required
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import delete, select, update

app = Flask(__name__)
db = SQLAlchemy(app)
login_manager = LoginManager(app)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    total = db.Column(db.Integer)


@app.route("/ac/<int:order_id>")
@login_required
def ac(order_id):
    stmt = select(Order).where(Order.id == order_id)
    order = db.session.execute(stmt).scalar_one()
    if order.user_id != current_user.id:
        abort(403)
    return jsonify({"total": order.total})


@app.route("/bc/<int:order_id>")
@login_required
def bc(order_id):
    order = db.session.execute(db.select(Order).where(Order.id == order_id)).scalar_one()
    if order.user_id != current_user.id:
        abort(403)
    return jsonify({"total": order.total})


@app.route("/cc/<int:order_id>")
@login_required
def cc(order_id):
    order = db.session.execute(
        select(Order)
        .where(Order.id == order_id)
    ).scalar_one()
    if order.user_id != current_user.id:
        abort(403)
    db.session.execute(delete(Order).where(Order.id == order_id))
    db.session.commit()
    return jsonify({"total": order.total})


@app.route("/dc/<int:order_id>")
@login_required
def dc(order_id):
    db.session.execute(delete(Order).where(Order.id == order_id, Order.user_id == current_user.id))
    db.session.commit()
    return jsonify({})


@app.route("/fo/<int:order_id>")
@login_required
def fo(order_id):
    db.session.execute(delete(Order).where(Order.id == order_id))
    db.session.commit()
    return jsonify({"me": current_user.id})


@app.route("/go/<int:order_id>")
@login_required
def go(order_id):
    stmt = select(Order).where(Order.id == order_id)
    order = db.session.execute(stmt).scalar_one()
    return jsonify({"total": order.total, "me": current_user.id})
""",
        "requirements.txt": """flask
flask-login
flask-sqlalchemy
""",
    },
    "csharp25": {
        "App.csproj": """<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup></Project>
""",
        "Controllers/OrdersController.cs": """using System.Linq;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace App.Controllers;

[Authorize]
[ApiController]
public class OrdersController : Controller
{
    private readonly AppDbContext _db;

    public OrdersController(AppDbContext db)
    {
        _db = db;
    }

    [HttpGet("/ao/{id}")]
    public IActionResult A(int id)
    {
        return Ok(new { order = _db.Orders.Find(id), me = User.Identity.Name });
    }

    [HttpGet("/bo/{id}")]
    public IActionResult B(int id)
    {
        return View(new OrderVm { Order = _db.Orders.FirstOrDefault(o => o.Id == id), UserId = User.FindFirstValue(ClaimTypes.NameIdentifier) });
    }

    [HttpGet("/cc/{id}")]
    public IActionResult C(int id)
    {
        return Ok(new { order = _db.Orders.FirstOrDefault(o => o.Id == id && o.UserId == User.FindFirstValue(ClaimTypes.NameIdentifier)), me = User.Identity.Name });
    }

    [HttpGet("/dc/{id}")]
    public IActionResult D(int id)
    {
        var order = _db.Orders.Find(id);
        if (order.UserId != User.FindFirstValue(ClaimTypes.NameIdentifier)) return Forbid();
        return Ok(new { order, me = User.Identity.Name });
    }
}
""",
    },
    "kotlin25": {
        "build.gradle.kts": """plugins { id("org.springframework.boot") version "3.2.0" }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web"); implementation("org.springframework.boot:spring-boot-starter-data-jpa") }
""",
        "src/main/kotlin/x/C.kt": """package x

import java.security.Principal
import org.springframework.http.HttpStatus
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*
import org.springframework.web.server.ResponseStatusException

@RestController
@PreAuthorize("isAuthenticated()")
class C(private val orders: OrderRepository) {

    @GetMapping("/ao/{id}")
    fun a(@PathVariable id: Long, principal: Principal): Map<String, Any> {
        return mapOf("order" to orders.findById(id).get(), "me" to principal.name)
    }

    @GetMapping("/bo/{id}")
    fun b(@PathVariable id: Long, principal: Principal) = OrderView(order = orders.findById(id).get(), me = principal.name)

    @GetMapping("/cc/{id}")
    fun c(@PathVariable id: Long, principal: Principal): Map<String, Any> {
        return mapOf("order" to orders.findByIdAndUsername(id, principal.name).get(), "me" to principal.name)
    }

    @GetMapping("/dc/{id}")
    fun d(@PathVariable id: Long, principal: Principal): Map<String, Any> {
        val order = orders.findById(id).get()
        if (order.username != principal.name) throw ResponseStatusException(HttpStatus.FORBIDDEN)
        return mapOf("order" to order, "me" to principal.name)
    }
}
""",
    },
    "nest25": {
        "package.json": """{"name":"nest","dependencies":{"@nestjs/common":"10","@nestjs/typeorm":"10","typeorm":"0.3","@nestjs/passport":"10"}}
""",
        "src/order.entity.ts": """import { Column, Entity, PrimaryGeneratedColumn } from 'typeorm';

@Entity()
export class Order {
  @PrimaryGeneratedColumn('uuid') id: string;
  @Column() userId: string;
  @Column() total: number;
}
""",
        "src/orders.controller.ts": """import { Controller, ForbiddenException, Get, Param, Req, UseGuards } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Order } from './order.entity';

@Controller()
@UseGuards(AuthGuard('jwt'))
export class OrdersController {
  constructor(@InjectRepository(Order) private readonly orders: Repository<Order>) {}

  @Get('/ao/:id')
  async a(@Param('id') id: string, @Req() req) {
    return { order: await this.orders.findOneBy({ id }), user: req.user };
  }

  @Get('/bo/:id')
  async b(@Param('id') id: string, @Req() req) {
    return {
      order: await this.orders.findOne({ where: { id } }),
      userId: req.user.id,
    };
  }

  @Get('/cc/:id')
  async c(@Param('id') id: string, @Req() req) {
    return { order: await this.orders.findOneBy({ id, userId: req.user.id }), user: req.user };
  }

  @Get('/dc/:id')
  async d(@Param('id') id: string, @Req() req) {
    const order = await this.orders.findOneBy({ id });
    if (order.userId !== req.user.id) throw new ForbiddenException();
    return { order, user: req.user };
  }
}
""",
    },
    "trpc25": {
        "package.json": """{"name":"trpc","dependencies":{"next":"14","@trpc/server":"11","zod":"3","@prisma/client":"5","next-auth":"4"}}
""",
        "src/server/routers/order.ts": """import { TRPCError } from '@trpc/server';
import { z } from 'zod';
import { protectedProcedure, router } from '../trpc';

export const orderRouter = router({
  ao: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {
    return { order: await ctx.db.order.findUnique({ where: { id: input.id } }), me: ctx.session.user.id };
  }),
  bo: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {
    const [order, user] = await Promise.all([
      ctx.db.order.findUnique({ where: { id: input.id } }),
      ctx.db.user.findUnique({ where: { id: ctx.session.user.id } }),
    ]);
    return { order, user };
  }),
  cc: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {
    return { order: await ctx.db.order.findFirst({ where: { id: input.id, userId: ctx.session.user.id } }), me: ctx.session.user.id };
  }),
  dc: protectedProcedure.input(z.object({ id: z.string() })).query(async ({ ctx, input }) => {
    const order = await ctx.db.order.findUnique({ where: { id: input.id } });
    if (order?.userId !== ctx.session.user.id) throw new TRPCError({ code: 'FORBIDDEN' });
    return { order, me: ctx.session.user.id };
  }),
});
""",
        "src/server/trpc.ts": """import { initTRPC, TRPCError } from '@trpc/server';
import type { Context } from './context';

const t = initTRPC.context<Context>().create();
export const router = t.router;
export const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.session?.user) throw new TRPCError({ code: 'UNAUTHORIZED' });
  return next({ ctx: { session: ctx.session, db: ctx.db } });
});
""",
    },
    "symfony25": {
        "composer.json": """{"require":{"symfony/framework-bundle":"^6","doctrine/orm":"^2"}}
""",
        "src/Controller/OrderController.php": """<?php
namespace App\\Controller;

use App\\Repository\\OrderRepository;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\Routing\\Annotation\\Route;
use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;

#[IsGranted('IS_AUTHENTICATED_FULLY')]
class OrderController extends AbstractController
{
    public function __construct(private OrderRepository $orders)
    {
    }

    #[Route('/ao/{id}', methods: ['GET'])]
    public function a(int $id): Response
    {
        return $this->render('order.html.twig', ['order' => $this->orders->find($id), 'user' => $this->getUser()]);
    }

    #[Route('/bo/{id}', methods: ['GET'])]
    public function b(int $id): Response
    {
        return $this->json([
            'order' => $this->orders->find($id),
            'user' => $this->getUser()->getId(),
        ]);
    }

    #[Route('/cc/{id}', methods: ['GET'])]
    public function c(int $id): Response
    {
        return $this->render('order.html.twig', ['order' => $this->orders->findOneBy(['id' => $id, 'user' => $this->getUser()]), 'user' => $this->getUser()]);
    }

    #[Route('/dc/{id}', methods: ['GET'])]
    public function d(int $id): Response
    {
        $order = $this->orders->find($id);
        if ($order->getUser() !== $this->getUser()) {
            throw $this->createAccessDeniedException();
        }
        return $this->render('order.html.twig', ['order' => $order, 'user' => $this->getUser()]);
    }
}
""",
    },
    "laravel27": {
        "app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Support\\Facades\\Auth;
use Illuminate\\Support\\Facades\\Log;

class OrderController extends Controller
{
    public function a($id)
    {
        return view('order')->with('order', Order::find($id))->with('user', auth()->user());
    }

    public function b($id)
    {
        return view('order')->with(['order' => Order::findOrFail($id)])->with(['user' => Auth::user()]);
    }

    public function d($id)
    {
        Log::info('order opened', ['order' => Order::find($id)->id, 'by' => auth()->id()]);
        return response()->json(Order::find($id));
    }

    public function e($id)
    {
        return view('order')->with('order', Order::where('user_id', auth()->id())->findOrFail($id))->with('user', auth()->user());
    }

    public function f($id)
    {
        return view('order')->with('order', auth()->user()->orders()->findOrFail($id))->with('user', auth()->user());
    }
}
""",
        "app/Models/Order.php": """<?php
namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
    protected $fillable = ['total'];
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/web.php": """<?php
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth')->group(function () {
    Route::get('/ao/{id}', [OrderController::class, 'a']);
    Route::get('/bo/{id}', [OrderController::class, 'b']);
    Route::get('/do/{id}', [OrderController::class, 'd']);
    Route::get('/ec/{id}', [OrderController::class, 'e']);
    Route::get('/fc/{id}', [OrderController::class, 'f']);
});
""",
    },
    "java27": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/C.java": """package x;

import java.security.Principal;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.ModelAndView;

@RestController
@PreAuthorize("isAuthenticated()")
public class C {
    private final OrderRepository orders;

    public C(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/ao/{id}")
    public String a(@PathVariable Long id, Model model, Principal principal) {
        model.addAttribute("order", orders.findById(id).get()).addAttribute("me", principal.getName());
        return "order";
    }

    @GetMapping("/bo/{id}")
    public ModelAndView b(@PathVariable Long id, Principal principal) {
        return new ModelAndView("order").addObject("order", orders.findById(id).get()).addObject("me", principal.getName());
    }

    @GetMapping("/do/{id}")
    public ResponseEntity<?> d(@PathVariable Long id, Principal principal) {
        return ResponseEntity.ok().header("X-User", principal.getName()).body(orders.findById(id).get());
    }

    @GetMapping("/eo/{id}")
    public String e(@PathVariable Long id, Principal principal) {
        return String.format("%s / %s", orders.findById(id).get().getTotal(), principal.getName());
    }

    @GetMapping("/fc/{id}")
    public ModelAndView f(@PathVariable Long id, Principal principal) {
        return new ModelAndView("order").addObject("order", orders.findByIdAndUsername(id, principal.getName()).get()).addObject("me", principal.getName());
    }

    @GetMapping("/gc/{id}")
    public ResponseEntity<?> g(@PathVariable Long id, Principal principal) {
        return ResponseEntity.ok().header("X-User", principal.getName()).body(orders.findByIdAndUsername(id, principal.getName()).get());
    }
}
""",
    },
    "node27": {
        "app.js": """const express = require('express');
const passport = require('passport');
const { Order } = require('./models');

const app = express();
const auth = passport.authenticate('jwt', { session: false });

app.get('/ao/:id', auth, async (req, res) => {
  res.send(`<h1>${(await Order.findById(req.params.id)).total}</h1><p>${req.user.name}</p>`);
});

app.get('/bo/:id', auth, async (req, res) => {
  const [order, user] = [await Order.findById(req.params.id), req.user];
  res.render('order', { order, user });
});

app.get('/do/:id', auth, async (req, res) => {
  res.set('X-User', req.user.id).json(await Order.findById(req.params.id));
});

app.get('/eo/:id', auth, async (req, res) => {
  res.locals.user = req.user;
  res.locals.order = await Order.findById(req.params.id);
  res.render('order');
});

app.get('/fc/:id', auth, async (req, res) => {
  res.set('X-User', req.user.id).json(await Order.findOne({ _id: req.params.id, owner: req.user.id }));
});

app.get('/gc/:id', auth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  if (!order.owner.equals(req.user._id)) return res.sendStatus(403);
  res.send(`<h1>${order.total}</h1><p>${req.user.name}</p>`);
});

app.listen(3000);
""",
        "models.js": """const mongoose = require('mongoose');
exports.Order = mongoose.model('Order', new mongoose.Schema({ owner: mongoose.ObjectId, total: Number }));
""",
        "package.json": """{"name":"n","dependencies":{"express":"4","mongoose":"7","passport":"0.6"}}
""",
    },
    "flask27": {
        "app.py": """import logging

from flask import Flask, abort, g, jsonify, render_template
from flask_login import LoginManager, current_user, login_required
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
db = SQLAlchemy(app)
login_manager = LoginManager(app)
log = logging.getLogger(__name__)


class Order(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer)
    total = db.Column(db.Integer)


@app.route("/ao/<int:order_id>")
@login_required
def a(order_id):
    return f"{Order.query.get(order_id).total} won, {current_user.name}"


@app.route("/bo/<int:order_id>")
@login_required
def b(order_id):
    order, user = Order.query.get(order_id), current_user
    return render_template("order.html", order=order, user=user)


@app.route("/do/<int:order_id>")
@login_required
def d(order_id):
    context = {"user": current_user}
    context["order"] = Order.query.get_or_404(order_id)
    return render_template("order.html", **context)


@app.route("/eo/<int:order_id>")
@login_required
def e(order_id):
    log.info("%s opened by %s", Order.query.get(order_id), current_user.id)
    return jsonify({"total": Order.query.get(order_id).total})


@app.route("/fo/<int:order_id>")
@login_required
def f(order_id):
    return "%s / %s" % (Order.query.get(order_id).total, current_user.name)


@app.route("/gc/<int:order_id>")
@login_required
def g_(order_id):
    order, user = Order.query.get(order_id), current_user
    if order.user_id != user.id:
        abort(403)
    return render_template("order.html", order=order, user=user)


@app.route("/hc/<int:order_id>")
@login_required
def h(order_id):
    context = {"user": current_user}
    context["order"] = Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()
    return render_template("order.html", **context)
""",
        "requirements.txt": """flask
flask-login
flask-sqlalchemy
""",
    },
    "go27": {
        "go.mod": """module x

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"fmt"
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Order struct {
	ID     uint
	UserID uint
	Total  int
}

var db *gorm.DB
var page = template.Must(template.ParseFiles("order.html"))

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("uid", uid)
		c.Next()
	}
}

func parse(t string) (uint, error) { return 0, fmt.Errorf("no") }

func find(id string) Order {
	var o Order
	db.First(&o, "id = ?", id)
	return o
}

func main() {
	r := gin.Default()
	r.Use(Auth())
	r.GET("/ao/:id", func(c *gin.Context) {
		page.Execute(c.Writer, map[string]any{"Order": find(c.Param("id")), "User": c.GetUint("uid")})
	})
	r.GET("/bo/:id", func(c *gin.Context) {
		order, uid := find(c.Param("id")), c.GetUint("uid")
		c.HTML(200, "order.html", gin.H{"order": order, "me": uid})
	})
	r.GET("/do/:id", func(c *gin.Context) {
		c.String(200, "%d %d", find(c.Param("id")).Total, c.GetUint("uid"))
	})
	r.GET("/ec/:id", func(c *gin.Context) {
		order, uid := find(c.Param("id")), c.GetUint("uid")
		if order.UserID != uid {
			c.AbortWithStatus(403)
			return
		}
		c.HTML(200, "order.html", gin.H{"order": order, "me": uid})
	})
	r.Run()
}
""",
    },
    "rails27": {
        "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :authenticate_user!

  def a
    @order, @user = Order.find(params[:id]), current_user
    render :show
  end

  def b
    render :show, locals: { order: Order.find(params[:id]), user: current_user }
  end

  def d
    render plain: "#{Order.find(params[:id]).total} #{current_user.name}"
  end

  def e
    render :show, locals: { order: current_user.orders.find(params[:id]), user: current_user }
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  get '/ao/:id', to: 'orders#a'
  get '/bo/:id', to: 'orders#b'
  get '/do/:id', to: 'orders#d'
  get '/ec/:id', to: 'orders#e'
end
""",
        "Gemfile": """source 'https://rubygems.org'
gem 'rails'
gem 'devise'
""",
    },
    "node29": {
        "app.js": """const express = require("express");
const passport = require("passport");
const { Order } = require("./models");

const app = express();
app.use(passport.authenticate("jwt", { session: false }));

function serialize(order, view) {
  return view === "full" ? order : { id: order.id };
}

app.get("/ac/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json({ id: order.id, memo: order.owner === req.user.id ? order.memo : undefined });
});

app.get("/bc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner === req.user.id;
  res.json({ id: order.id, ...(mine && { memo: order.memo }) });
});

app.get("/cc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner === req.user.id;
  return mine ? res.json(order) : res.sendStatus(403);
});

app.get("/dc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  let memo = null;
  if (order.owner === req.user.id) {
    memo = order.memo;
  }
  res.json({ id: order.id, memo });
});

app.get("/ec/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const body = { id: order.id };
  if (order.owner === req.user.id) {
    body.memo = order.memo;
  }
  res.json(body);
});

app.get("/fo/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.json({ memo: order.memo, by: order.owner === req.user.id ? "me" : order.ownerName });
});

app.get("/go/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner === req.user.id;
  res.json({ order, label: mine ? "mine" : "other" });
});

app.get("/hc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const view = order.owner === req.user.id ? "full" : "brief";
  res.json(serialize(order, view));
});

app.get("/ic/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner === req.user.id;
  res.json(mine ? order : { id: order.id });
});

app.get("/jo/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner === req.user.id;
  res.json({ ...order.toObject(), mine: mine ? 1 : 0 });
});

app.get("/kc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner === req.user.id;
  res.json({ id: order.id, memo: mine && order.memo });
});

module.exports = app;
""",
        "models.js": """const mongoose = require('mongoose');
exports.Order = mongoose.model('Order', new mongoose.Schema({ owner: mongoose.ObjectId, total: Number }));
""",
        "package.json": """{"name":"n","dependencies":{"express":"4","mongoose":"7","passport":"0.6"}}
""",
    },
    "node30": {
        "app.js": """const express = require("express");
const passport = require("passport");
const pick = require("lodash/pick");
const { Order } = require("./models");

const app = express();
app.use(passport.authenticate("jwt", { session: false }));


app.get("/bc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const page = order.owner === req.user.id ? "order" : "denied";
  res.render(page, { order });
});

app.get("/cc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.render(order.owner === req.user.id ? "order" : "denied", { order });
});

app.get("/dc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const target = order.owner === req.user.id ? null : "/login";
  if (target) return res.redirect(target);
  res.json(order);
});

app.get("/eo/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const perms = { edit: order.owner === req.user.id, view: true };
  res.json({ order, perms });
});

app.get("/fo/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const note = order.owner !== req.user.id ? `by ${order.ownerName}` : "by you";
  res.json({ memo: order.memo, note });
});

app.get("/gc/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const fields = order.owner === req.user.id ? ["id", "memo"] : ["id"];
  res.json(pick(order, fields));
});

app.get("/ho/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  res.locals.mine = order.owner === req.user.id;
  res.render("order", { order });
});

app.get("/ic/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const ok = order.owner === req.user.id;
  if (!ok) {
    res.sendStatus(403);
  } else {
    res.json(order);
  }
});

app.get("/jo/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  const cls = order.owner === req.user.id ? "mine" : "";
  res.render("order", { order, cls });
});

app.get("/ko/:id", async (req, res) => {
  const order = await Order.findById(req.params.id);
  order.mine = order.owner === req.user.id;
  res.json(order);
});

module.exports = app;
""",
        "models.js": """const mongoose = require('mongoose');
exports.Order = mongoose.model('Order', new mongoose.Schema({ owner: mongoose.ObjectId, total: Number }));
""",
        "package.json": """{"name":"n","dependencies":{"express":"4","mongoose":"7","passport":"0.6"}}
""",
    },
    "fastapi29": {
        "app/__init__.py": """""",
        "app/main.py": """from fastapi import Depends, FastAPI
from sqlalchemy.orm import Session

from app.users import get_current_user, get_db
from app.models import Order

app = FastAPI()


@app.get("/ac/{order_id}")
def ac(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    return {"id": order.id, "memo": order.memo if order.user_id == user.id else None}


@app.get("/bc/{order_id}")
def bc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    body = {"id": order.id}
    if order.user_id == user.id:
        body["memo"] = order.memo
    return body


@app.get("/cc/{order_id}")
def cc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    memo = ""
    if order.user_id == user.id:
        memo = order.memo
    return {"id": order.id, "memo": memo}


@app.get("/do/{order_id}")
def do(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    return {"memo": order.memo, "by": "me" if order.user_id == user.id else order.user.name}


@app.get("/eo/{order_id}")
def eo(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    kind = "mine" if order.user_id == user.id else "other"
    return {"memo": order.memo, "kind": kind}


@app.get("/fc/{order_id}")
def fc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    return {"id": order.id, **({"memo": order.memo} if order.user_id == user.id else {})}


@app.get("/gc/{order_id}")
def gc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    mine = order.user_id == user.id
    return order if mine else {"id": order.id}


@app.get("/hc/{order_id}")
def hc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    mine = order.user_id == user.id
    return {"id": order.id, "memo": mine and order.memo}
""",
        "app/models.py": """from sqlalchemy import Column, ForeignKey, Integer, String
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    memo = Column(String)
    user = relationship("User")
""",
        "app/users.py": """from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from app.auth import decode
from app.db import SessionLocal

oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(token: str = Depends(oauth2)):
    user = decode(token)
    if user is None:
        raise HTTPException(status_code=401)
    return user
""",
        "requirements.txt": """fastapi
sqlalchemy
""",
    },
    "fastapi30": {
        "app/__init__.py": """""",
        "app/main.py": """from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.users import get_current_user, get_db
from app.models import Order

app = FastAPI()


@app.get("/bc/{order_id}")
def bc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    return order if order.user_id == user.id else {}


@app.get("/co/{order_id}")
def co(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    return {**order.__dict__, "mine": order.user_id == user.id}


@app.get("/ec/{order_id}")
def ec(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    status = 200 if order.user_id == user.id else 403
    if status == 403:
        raise HTTPException(status_code=status)
    return order


@app.get("/fc/{order_id}")
def fc(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    visible = order.user_id == user.id
    return {"memo": order.memo} if visible else JSONResponse({}, status_code=403)


@app.get("/go/{order_id}")
def go(order_id: int, db: Session = Depends(get_db), user=Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    badge = "mine"
    if order.user_id != user.id:
        badge = "other"
    return {"memo": order.memo, "badge": badge}
""",
        "app/models.py": """from sqlalchemy import Column, ForeignKey, Integer, String
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    memo = Column(String)
    user = relationship("User")
""",
        "app/users.py": """from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer

from app.auth import decode
from app.db import SessionLocal

oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(token: str = Depends(oauth2)):
    user = decode(token)
    if user is None:
        raise HTTPException(status_code=401)
    return user
""",
        "requirements.txt": """fastapi
sqlalchemy
""",
    },
    "java29": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/C.java": """package x;

import java.security.Principal;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@PreAuthorize("isAuthenticated()")
public class C {
    private final OrderRepository orders;

    public C(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/ac/{id}")
    @ResponseBody
    public Map<String, Object> ac(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        return Map.of("id", order.getId(), "memo", order.getUsername().equals(principal.getName()) ? order.getMemo() : "");
    }

    @GetMapping("/bc/{id}")
    public String bc(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        boolean mine = order.getUsername().equals(principal.getName());
        String memo = mine ? order.getMemo() : null;
        model.addAttribute("id", order.getId());
        model.addAttribute("memo", memo);
        return "order";
    }

    @GetMapping("/co/{id}")
    public String co(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        model.addAttribute("order", order);
        model.addAttribute("by", order.getUsername().equals(principal.getName()) ? "me" : order.getUsername());
        return "order";
    }

    @GetMapping("/dc/{id}")
    public String dc(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        model.addAttribute("id", order.getId());
        if (order.getUsername().equals(principal.getName())) {
            model.addAttribute("memo", order.getMemo());
        }
        return "order";
    }

}
""",
    },
    "java30": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/C.java": """package x;

import java.security.Principal;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@PreAuthorize("isAuthenticated()")
public class C {
    private final OrderRepository orders;

    public C(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/ac/{id}")
    public String ac(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        String view = order.getUsername().equals(principal.getName()) ? "order" : "denied";
        model.addAttribute("order", order);
        return view;
    }

    @GetMapping("/bc/{id}")
    public String bc(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        model.addAttribute("order", order);
        return order.getUsername().equals(principal.getName()) ? "order" : "redirect:/";
    }

    @GetMapping("/co/{id}")
    public String co(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        model.addAttribute("order", order);
        model.addAttribute("css", order.getUsername().equals(principal.getName()) ? "mine" : "");
        return "order";
    }

    @GetMapping("/do/{id}")
    public String do(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        OrderView view = new OrderView(order);
        view.setMine(order.getUsername().equals(principal.getName()));
        model.addAttribute("view", view);
        return "order";
    }

}
""",
    },
    "kotlin29": {
        "build.gradle.kts": """plugins { id("org.springframework.boot") version "3.2.0" }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web"); implementation("org.springframework.boot:spring-boot-starter-data-jpa") }
""",
        "src/main/kotlin/x/C.kt": """package x

import java.security.Principal
import org.springframework.http.HttpStatus
import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*
import org.springframework.web.server.ResponseStatusException

@RestController
@PreAuthorize("isAuthenticated()")
class C(private val orders: OrderRepository) {

    @GetMapping("/ac/{id}")
    fun ac(@PathVariable id: Long, principal: Principal): Map<String, Any?> {
        val order = orders.findById(id).get()
        return mapOf("id" to order.id, "memo" to if (order.username == principal.name) order.memo else null)
    }

    @GetMapping("/bo/{id}")
    fun bo(@PathVariable id: Long, principal: Principal): Map<String, Any?> {
        val order = orders.findById(id).get()
        return mapOf("memo" to order.memo, "by" to if (order.username == principal.name) "me" else "other")
    }

    @GetMapping("/co/{id}")
    fun co(@PathVariable id: Long, principal: Principal): Map<String, Any?> {
        val order = orders.findById(id).get()
        val mine = order.username == principal.name
        return mapOf("order" to order, "mine" to mine)
    }

    @GetMapping("/dc/{id}")
    fun dc(@PathVariable id: Long, principal: Principal): Map<String, Any?> {
        val order = orders.findById(id).get()
        val memo = if (order.username == principal.name) order.memo else null
        return mapOf("id" to order.id, "memo" to memo)
    }

    @GetMapping("/eo/{id}")
    fun eo(@PathVariable id: Long, principal: Principal): Map<String, Any?> {
        val order = orders.findById(id).get()
        val kind = if (order.username == principal.name) "mine" else "other"
        return mapOf("order" to order, "kind" to kind)
    }

    @GetMapping("/fo/{id}")
    fun fo(@PathVariable id: Long, principal: Principal): Map<String, Any?> {
        val order = orders.findById(id).get()
        var mine = false
        if (order.username == principal.name) {
            mine = true
        }
        return mapOf("order" to order, "mine" to mine)
    }

}
""",
    },
    "laravel29": {
        "app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Support\\Facades\\Auth;

class OrderController extends Controller
{
    public function ac($id)
    {
        $order = Order::findOrFail($id);
        return response()->json(['id' => $order->id, 'memo' => $order->user_id === Auth::id() ? $order->memo : null]);
    }

    public function bo($id)
    {
        $order = Order::findOrFail($id);
        return response()->json(['memo' => $order->memo, 'by' => $order->user_id === Auth::id() ? 'me' : $order->user->name]);
    }

    public function cc($id)
    {
        $order = Order::findOrFail($id);
        $data = ['id' => $order->id];
        if ($order->user_id === Auth::id()) {
            $data['memo'] = $order->memo;
        }
        return response()->json($data);
    }

    public function dc($id)
    {
        $order = Order::findOrFail($id);
        $memo = null;
        if ($order->user_id === Auth::id()) {
            $memo = $order->memo;
        }
        return view('order', ['id' => $order->id, 'memo' => $memo]);
    }

    public function eo($id)
    {
        $order = Order::findOrFail($id);
        $kind = $order->user_id === Auth::id() ? 'mine' : 'other';
        return view('order', ['order' => $order, 'kind' => $kind]);
    }

    public function fo($id)
    {
        $order = Order::findOrFail($id);
        if ($order->user_id === Auth::id()) {
            $kind = 'mine';
        } else {
            $kind = 'other';
        }
        return view('order', compact('order', 'kind'));
    }

}
""",
        "app/Models/Order.php": """<?php
namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
    protected $fillable = ['total'];
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/web.php": """<?php
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth')->group(function () {
    Route::get('/ac/{id}', [OrderController::class, 'ac']);
    Route::get('/bo/{id}', [OrderController::class, 'bo']);
    Route::get('/cc/{id}', [OrderController::class, 'cc']);
    Route::get('/dc/{id}', [OrderController::class, 'dc']);
    Route::get('/eo/{id}', [OrderController::class, 'eo']);
    Route::get('/fo/{id}', [OrderController::class, 'fo']);
});
""",
    },
    "laravel30": {
        "app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Support\\Facades\\Auth;

class OrderController extends Controller
{
    public function ac($id)
    {
        $order = Order::findOrFail($id);
        $page = $order->user_id === Auth::id() ? 'order' : 'denied';
        return view($page, compact('order'));
    }

    public function bo($id)
    {
        $order = Order::findOrFail($id);
        return view('order', ['order' => $order])->with('mine', $order->user_id === Auth::id());
    }

    public function co($id)
    {
        $order = Order::findOrFail($id);
        $order->mine = $order->user_id === Auth::id();
        return response()->json($order);
    }

    public function dc($id)
    {
        $order = Order::findOrFail($id);
        if ($order->user_id !== Auth::id()) {
            $order = null;
        }
        return view('order', compact('order'));
    }

}
""",
        "app/Models/Order.php": """<?php
namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
    protected $fillable = ['total'];
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/web.php": """<?php
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth')->group(function () {
    Route::get('/ac/{id}', [OrderController::class, 'ac']);
    Route::get('/bo/{id}', [OrderController::class, 'bo']);
    Route::get('/co/{id}', [OrderController::class, 'co']);
    Route::get('/dc/{id}', [OrderController::class, 'dc']);
});
""",
    },
    "rails29": {
        "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :authenticate_user!

  def ac
    order = Order.find(params[:id])
    render json: { id: order.id, memo: order.user_id == current_user.id ? order.memo : nil }
  end

  def bo
    order = Order.find(params[:id])
    render json: { memo: order.memo, by: order.user_id == current_user.id ? 'me' : order.user.name }
  end

  def cc
    order = Order.find(params[:id])
    @id = order.id
    @memo = order.memo if order.user_id == current_user.id
    render :show
  end

  def do
    @order = Order.find(params[:id])
    @kind = @order.user_id == current_user.id ? 'mine' : 'other'
    render :show
  end

  def eo
    @order = Order.find(params[:id])
    @mine = true if @order.user_id == current_user.id
    render :show
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  get '/ac/:id', to: 'orders#ac'
  get '/bo/:id', to: 'orders#bo'
  get '/cc/:id', to: 'orders#cc'
  get '/do/:id', to: 'orders#do'
  get '/eo/:id', to: 'orders#eo'
end
""",
        "Gemfile": """source 'https://rubygems.org'
gem 'rails'
gem 'devise'
""",
    },
    "rails30": {
        "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :authenticate_user!

  def ac
    @order = Order.find(params[:id])
    @order = nil if @order.user_id != current_user.id
    render :show
  end

  def bo
    order = Order.find(params[:id])
    render :show, locals: { order: order, mine: order.user_id == current_user.id }
  end

  def cc
    @order = Order.find(params[:id])
    render(@order.user_id == current_user.id ? :show : :denied)
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  get '/ac/:id', to: 'orders#ac'
  get '/bo/:id', to: 'orders#bo'
  get '/cc/:id', to: 'orders#cc'
end
""",
        "Gemfile": """source 'https://rubygems.org'
gem 'rails'
gem 'devise'
""",
    },
    "go29": {
        "go.mod": """module x

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Order struct {
	ID     uint
	UserID uint
	Memo   string
}

var db *gorm.DB

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("uid", uid)
		c.Next()
	}
}

func parse(t string) (uint, error) { return 0, fmt.Errorf("no") }

func main() {
	r := gin.Default()
	r.Use(Auth())
	r.GET("/ac/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		memo := ""
		if order.UserID == c.GetUint("uid") {
			memo = order.Memo
		}
		c.JSON(200, gin.H{"id": order.ID, "memo": memo})
	})
	r.GET("/bc/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		if order.UserID != c.GetUint("uid") {
			order.Memo = ""
		}
		c.JSON(200, order)
	})
	r.GET("/co/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		by := "other"
		if order.UserID == c.GetUint("uid") {
			by = "me"
		}
		c.JSON(200, gin.H{"memo": order.Memo, "by": by})
	})
	r.GET("/dc/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		body := gin.H{"id": order.ID}
		if order.UserID == c.GetUint("uid") {
			body["memo"] = order.Memo
		}
		c.JSON(200, body)
	})
	r.Run()
}
""",
    },
    "go30": {
        "go.mod": """module x

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Order struct {
	ID     uint
	UserID uint
	Memo   string
}

var db *gorm.DB

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("uid", uid)
		c.Next()
	}
}

func parse(t string) (uint, error) { return 0, fmt.Errorf("no") }

func main() {
	r := gin.Default()
	r.Use(Auth())
	r.GET("/ac/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		var err error
		if order.UserID != c.GetUint("uid") {
			err = errors.New("no")
		}
		if err != nil {
			c.JSON(403, gin.H{})
			return
		}
		c.JSON(200, order)
	})
	r.GET("/bo/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		role := "viewer"
		if order.UserID == c.GetUint("uid") {
			role = "owner"
		}
		c.HTML(200, "order.tmpl", gin.H{"order": order, "role": role})
	})
	r.GET("/cc/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		tmpl := "denied.tmpl"
		if order.UserID == c.GetUint("uid") {
			tmpl = "order.tmpl"
		}
		c.HTML(200, tmpl, gin.H{"order": order})
	})
	r.GET("/do/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		c.JSON(200, gin.H{"order": order, "mine": order.UserID == c.GetUint("uid")})
	})
	r.Run()
}
""",
    },
    "django28": {
        "manage.py": """import django
""",
        "requirements.txt": """django
""",
        "tasks/__init__.py": """""",
        "tasks/models.py": """from django.db import models


class Project(models.Model):
    members = models.ManyToManyField("auth.User")


class Task(models.Model):
    project = models.ForeignKey(Project, on_delete=models.CASCADE)
    owner = models.ForeignKey("auth.User", on_delete=models.CASCADE)
    people = models.ManyToManyField("auth.User", related_name="tasks")
    title = models.TextField()
""",
        "tasks/urls.py": """from django.urls import path

from . import views

urlpatterns = [
    path("ao/<int:task_id>", views.a),
    path("bo/<int:task_id>", views.b),
    path("do/<int:task_id>", views.d),
    path("eo/<int:task_id>", views.e),
    path("fc/<int:task_id>", views.f),
    path("gc/<int:task_id>", views.g),
    path("hc/<int:task_id>", views.h),
]
""",
        "tasks/views.py": """from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import redirect, render

from .models import Task


@login_required
def a(request, task_id):
    task = Task.objects.get(pk=task_id)
    mine = False
    if task.people.filter(username=request.user.username).exists():
        mine = True
    return render(request, "task.html", {"task": task, "mine": mine})


@login_required
def b(request, task_id):
    task = Task.objects.get(pk=task_id)
    chief = False
    if request.user.groups.filter(name="managers").exists():
        chief = True
    mine = False
    if task.people.filter(username=request.user.username).exists():
        mine = True
    elif chief:
        people = task.project.members
        if people.filter(username=request.user.username).exists():
            mine = True
    return render(request, "task.html", {"task": task, "mine": mine})


@login_required
def d(request, task_id):
    task = Task.objects.get(pk=task_id)
    can_edit = task.owner == request.user
    return render(request, "task.html", {"task": task, "can_edit": can_edit})


@login_required
def e(request, task_id):
    task = Task.objects.get(pk=task_id)
    if task.owner == request.user:
        role = "owner"
    else:
        role = "guest"
    return render(request, "task.html", {"task": task, "role": role})


@login_required
def f(request, task_id):
    task = Task.objects.get(pk=task_id)
    mine = False
    if task.people.filter(username=request.user.username).exists():
        mine = True
    if not mine:
        return HttpResponseForbidden()
    return render(request, "task.html", {"task": task, "mine": mine})


@login_required
def g(request, task_id):
    task = Task.objects.get(pk=task_id)
    allowed = False
    if task.owner == request.user:
        allowed = True
    elif task.project.members.filter(pk=request.user.pk).exists():
        allowed = True
    if allowed:
        return render(request, "task.html", {"task": task})
    return redirect("home")


@login_required
def h(request, task_id):
    task = Task.objects.get(pk=task_id)
    mine = task.people.filter(username=request.user.username).exists()
    return render(request, "task.html", {"task": task if mine else None, "mine": mine})
""",
    },
    "node28": {
        "app.js": """const express = require('express');
const passport = require('passport');
const { Order } = require('./models');

const app = express();
const auth = passport.authenticate('jwt', { session: false });

app.get('/ao/:id', auth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  let mine = false;
  if (order.owner.equals(req.user._id)) {
    mine = true;
  }
  res.render('order', { order, mine });
});

app.get('/bo/:id', auth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  const mine = order.owner.toString() === req.user.id;
  res.json({ order, mine });
});

app.get('/dc/:id', auth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  let mine = false;
  if (order.owner.equals(req.user._id)) {
    mine = true;
  }
  if (!mine) return res.sendStatus(403);
  res.render('order', { order, mine });
});

app.get('/ec/:id', auth, async (req, res) => {
  const order = await Order.findById(req.params.id);
  let ok = false;
  if (order.owner.equals(req.user._id)) ok = true;
  if (ok) {
    res.render('order', { order });
  } else {
    res.sendStatus(404);
  }
});

app.listen(3000);
""",
        "models.js": """const mongoose = require('mongoose');
exports.Order = mongoose.model('Order', new mongoose.Schema({ owner: mongoose.ObjectId, total: Number }));
""",
        "package.json": """{"name":"n","dependencies":{"express":"4","mongoose":"7","passport":"0.6"}}
""",
    },
    "laravel28": {
        "app/Http/Controllers/OrderController.php": """<?php
namespace App\\Http\\Controllers;

use App\\Models\\Order;
use Illuminate\\Support\\Facades\\Auth;

class OrderController extends Controller
{
    public function a($id)
    {
        $order = Order::findOrFail($id);
        $mine = false;
        if ($order->user_id === Auth::id()) {
            $mine = true;
        }
        return view('order', ['order' => $order, 'mine' => $mine]);
    }

    public function b($id)
    {
        $order = Order::findOrFail($id);
        $canEdit = $order->user_id === auth()->id();
        return view('order', compact('order', 'canEdit'));
    }

    public function d($id)
    {
        $order = Order::findOrFail($id);
        $mine = false;
        if ($order->user_id === Auth::id()) {
            $mine = true;
        }
        abort_unless($mine, 403);
        return view('order', ['order' => $order, 'mine' => $mine]);
    }
}
""",
        "app/Models/Order.php": """<?php
namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Order extends Model
{
    protected $fillable = ['total'];
}
""",
        "composer.json": """{"require":{"laravel/framework":"^10"}}
""",
        "routes/web.php": """<?php
use App\\Http\\Controllers\\OrderController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth')->group(function () {
    Route::get('/ao/{id}', [OrderController::class, 'a']);
    Route::get('/bo/{id}', [OrderController::class, 'b']);
    Route::get('/dc/{id}', [OrderController::class, 'd']);
});
""",
    },
    "java28": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/C.java": """package x;

import java.security.Principal;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@Controller
@PreAuthorize("isAuthenticated()")
public class C {
    private final OrderRepository orders;

    public C(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/ao/{id}")
    public String a(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        boolean mine = false;
        if (order.getUsername().equals(principal.getName())) {
            mine = true;
        }
        model.addAttribute("order", order);
        model.addAttribute("mine", mine);
        return "order";
    }

    @GetMapping("/bo/{id}")
    public String b(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        boolean mine = order.getUsername().equals(principal.getName());
        model.addAttribute("order", order);
        model.addAttribute("mine", mine);
        return "order";
    }

    @GetMapping("/dc/{id}")
    public String d(@PathVariable Long id, Model model, Principal principal) {
        Order order = orders.findById(id).get();
        boolean mine = false;
        if (order.getUsername().equals(principal.getName())) {
            mine = true;
        }
        if (!mine) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        model.addAttribute("order", order);
        return "order";
    }
}
""",
    },
    "go28": {
        "go.mod": """module x

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	gorm.io/gorm v1.25.0
)
""",
        "main.go": """package main

import (
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Order struct {
	ID     uint
	UserID uint
	Total  int
}

var db *gorm.DB

func Auth() gin.HandlerFunc {
	return func(c *gin.Context) {
		uid, err := parse(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("uid", uid)
		c.Next()
	}
}

func parse(t string) (uint, error) { return 0, fmt.Errorf("no") }

func main() {
	r := gin.Default()
	r.Use(Auth())
	r.GET("/ao/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		mine := false
		if order.UserID == c.GetUint("uid") {
			mine = true
		}
		c.JSON(200, gin.H{"order": order, "mine": mine})
	})
	r.GET("/bo/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		mine := order.UserID == c.GetUint("uid")
		c.JSON(200, gin.H{"order": order, "mine": mine})
	})
	r.GET("/dc/:id", func(c *gin.Context) {
		var order Order
		db.First(&order, "id = ?", c.Param("id"))
		mine := false
		if order.UserID == c.GetUint("uid") {
			mine = true
		}
		if !mine {
			c.AbortWithStatus(403)
			return
		}
		c.JSON(200, gin.H{"order": order, "mine": mine})
	})
	r.Run()
}
""",
    },
    "rails28": {
        "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  before_action :authenticate_user!

  def a
    @order = Order.find(params[:id])
    @mine = false
    if @order.user_id == current_user.id
      @mine = true
    end
    render :show
  end

  def b
    @order = Order.find(params[:id])
    @can_edit = @order.user_id == current_user.id
    render :show
  end

  def d
    @order = Order.find(params[:id])
    mine = false
    if @order.user_id == current_user.id
      mine = true
    end
    return head :forbidden unless mine
    render :show
  end
end
""",
        "config/routes.rb": """Rails.application.routes.draw do
  get '/ao/:id', to: 'orders#a'
  get '/bo/:id', to: 'orders#b'
  get '/dc/:id', to: 'orders#d'
end
""",
        "Gemfile": """source 'https://rubygems.org'
gem 'rails'
gem 'devise'
""",
    },
    "java26": {
        "pom.xml": """<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>
""",
        "src/main/java/x/AdminController.java": """package x;

import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin/orders")
public class AdminController {
    private final OrderRepository orders;

    public AdminController(OrderRepository orders) {
        this.orders = orders;
    }

    @PreAuthorize("isAuthenticated()")
    @DeleteMapping("/ao/{id}")
    public void a(@PathVariable Long id) {
        orders.deleteById(id);
    }

    @Secured("IS_AUTHENTICATED_FULLY")
    @DeleteMapping("/co/{id}")
    public void b(@PathVariable Long id) {
        orders.deleteById(id);
    }

    @PreAuthorize("isFullyAuthenticated()")
    @DeleteMapping("/do/{id}")
    public void d(@PathVariable Long id) {
        orders.deleteById(id);
    }

    @PreAuthorize("permitAll()")
    @DeleteMapping("/eo/{id}")
    public void e(@PathVariable Long id) {
        orders.deleteById(id);
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/fc/{id}")
    public void f(@PathVariable Long id) {
        orders.deleteById(id);
    }

    @PreAuthorize("isAuthenticated() and hasAuthority('ORDER_WRITE')")
    @DeleteMapping("/gc/{id}")
    public void g(@PathVariable Long id) {
        orders.deleteById(id);
    }

    @Secured("ROLE_ADMIN")
    @DeleteMapping("/hc/{id}")
    public void h(@PathVariable Long id) {
        orders.deleteById(id);
    }
}
""",
    },
    "kotlin26": {
        "build.gradle.kts": """plugins { id("org.springframework.boot") version "3.2.0" }
dependencies { implementation("org.springframework.boot:spring-boot-starter-web"); implementation("org.springframework.boot:spring-boot-starter-data-jpa") }
""",
        "src/main/kotlin/x/AdminController.kt": """package x

import org.springframework.security.access.prepost.PreAuthorize
import org.springframework.web.bind.annotation.*

@RestController
@PreAuthorize("isAuthenticated()")
@RequestMapping("/admin/orders")
class AdminController(private val orders: OrderRepository) {

    @DeleteMapping("/ao/{id}")
    fun a(@PathVariable id: Long) {
        orders.deleteById(id)
    }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/cc/{id}")
    fun c(@PathVariable id: Long) {
        orders.deleteById(id)
    }
}
""",
    },
    "symfony26": {
        "composer.json": """{"require":{"symfony/framework-bundle":"^6","doctrine/orm":"^2"}}
""",
        "src/Controller/AdminController.php": """<?php
namespace App\\Controller;

use App\\Repository\\OrderRepository;
use Symfony\\Bundle\\FrameworkBundle\\Controller\\AbstractController;
use Symfony\\Component\\HttpFoundation\\Response;
use Symfony\\Component\\Routing\\Annotation\\Route;
use Symfony\\Component\\Security\\Http\\Attribute\\IsGranted;

class AdminController extends AbstractController
{
    public function __construct(private OrderRepository $orders)
    {
    }

    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    #[Route('/admin/orders/ao/{id}', methods: ['DELETE'])]
    public function a(int $id): Response
    {
        $this->orders->remove($this->orders->find($id), true);
        return $this->json([]);
    }

    #[Route('/admin/orders/co/{id}', methods: ['DELETE'])]
    public function c(int $id): Response
    {
        $this->denyAccessUnlessGranted('IS_AUTHENTICATED_REMEMBERED');
        $this->orders->remove($this->orders->find($id), true);
        return $this->json([]);
    }

    #[IsGranted('ROLE_ADMIN')]
    #[Route('/admin/orders/dc/{id}', methods: ['DELETE'])]
    public function d(int $id): Response
    {
        $this->orders->remove($this->orders->find($id), true);
        return $this->json([]);
    }

    #[Route('/admin/orders/ec/{id}', methods: ['DELETE'])]
    public function e(int $id): Response
    {
        $this->denyAccessUnlessGranted('ROLE_ADMIN');
        $this->orders->remove($this->orders->find($id), true);
        return $this->json([]);
    }
}
""",
    },
}
