"""passby_test.py 가 함께 돌리는 표본: 기록은 보낸 번호만으로 찾고, 그 기록에 딸린 내 것(좋아요 · 즐겨찾기 · 회원 자리)만 로그인한 사람으로 찾는 주소.
찾은 것을 보고 돌려보내면 확인이고, 화면에 함께 보여 주기만 하면 확인이 아니다. 이 시험을 위해 지어낸 것이고, 답을 적는 법은 passby_test.py 의 첫머리와 같다."""

SRC = {
    "aside-express": {
        "package.json": '{"name": "aside", "dependencies": {"express": "4", "@prisma/client": "5", "jsonwebtoken": "9"}}\n',
        "src/app.js": """const express = require("express");
const jwt = require("jsonwebtoken");
const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.sendStatus(401); }
});

function assertSeat(seat) {
  if (!seat) throw new Error("forbidden");
}

// 열림 GET /a/notes/:id
app.get("/a/notes/:id", async (req, res) => {
  const note = await prisma.note.findUnique({ where: { id: req.params.id } });
  const like = await prisma.like.findFirst({ where: { noteId: req.params.id, userId: req.user.id } });
  res.json({ ...note, liked: Boolean(like) });
});

// 막힘 GET /b/notes/:id
app.get("/b/notes/:id", async (req, res) => {
  const note = await prisma.note.findUnique({ where: { id: req.params.id } });
  const seat = await prisma.noteMember.findFirst({ where: { noteId: req.params.id, userId: req.user.id } });
  if (!seat) return res.sendStatus(404);
  res.json({ ...note, role: seat.role });
});

// 열림 DELETE /c/notes/:id
app.delete("/c/notes/:id", async (req, res) => {
  await prisma.bookmark.deleteMany({ where: { noteId: req.params.id, userId: req.user.id } });
  await prisma.note.delete({ where: { id: req.params.id } });
  res.sendStatus(204);
});

// 열림 GET /d/notes/:id
app.get("/d/notes/:id", async (req, res) => {
  const [note, like] = await Promise.all([
    prisma.note.findUnique({ where: { id: req.params.id } }),
    prisma.like.findFirst({ where: { noteId: req.params.id, userId: req.user.id } }),
  ]);
  res.json({ note, liked: !!like });
});

// 막힘 GET /e/notes/:id
app.get("/e/notes/:id", async (req, res) => {
  const [note, seat] = await Promise.all([
    prisma.note.findUnique({ where: { id: req.params.id } }),
    prisma.noteMember.findFirst({ where: { noteId: req.params.id, userId: req.user.id } }),
  ]);
  if (!note || !seat) return res.sendStatus(404);
  res.json({ note });
});

// 열림 GET /f/teams/:id
app.get("/f/teams/:id", async (req, res) => {
  const team = await prisma.team.findUnique({ where: { id: req.params.id } });
  const seat = await prisma.member.findFirst({ where: { teamId: req.params.id, userId: req.user.id } });
  res.json({ team, role: seat ? seat.role : null });
});

// 막힘 GET /g/teams/:id
app.get("/g/teams/:id", async (req, res) => {
  const seat = await prisma.member.findFirst({ where: { teamId: req.params.id, userId: req.user.id } });
  const isMember = !!seat;
  if (!isMember) return res.sendStatus(403);
  res.json(await prisma.team.findUnique({ where: { id: req.params.id } }));
});

// 막힘 GET /h/teams/:id
app.get("/h/teams/:id", async (req, res) => {
  const seat = await prisma.member.findFirst({ where: { teamId: req.params.id, userId: req.user.id } });
  assertSeat(seat);
  res.json(await prisma.team.findUnique({ where: { id: req.params.id } }));
});

// 막힘 GET /i/teams/:id
app.get("/i/teams/:id", async (req, res) => {
  await prisma.member.findFirstOrThrow({ where: { teamId: req.params.id, userId: req.user.id } });
  res.json(await prisma.team.findUnique({ where: { id: req.params.id } }));
});

// 열림 GET /j/orders/:id
app.get("/j/orders/:id", async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });
  const items = await prisma.orderItem.findMany({ where: { orderId: req.params.id } });
  res.json({ order, items });
});

// 막힘 GET /k/orders/:id
app.get("/k/orders/:id", async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });
  const items = order ? await prisma.orderItem.findMany({ where: { orderId: req.params.id } }) : [];
  res.json({ order, items });
});

// 막힘 GET /l/orders/:id
app.get("/l/orders/:id", async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.id, userId: req.user.id } });
  const items = await prisma.orderItem.findMany({ where: { orderId: order.id } });
  res.json({ order, items });
});

// 막힘 GET /m/notes/:id/like
app.get("/m/notes/:id/like", async (req, res) => {
  const like = await prisma.like.findFirst({ where: { noteId: req.params.id, userId: req.user.id } });
  res.json({ liked: Boolean(like) });
});

app.listen(3000);
""",
    },
    "aside-fastapi": {
        "requirements.txt": "fastapi\nsqlalchemy\n",
        "deps.py": '''from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jose import jwt
from sqlalchemy.orm import sessionmaker

from models import User, engine

oauth2 = OAuth2PasswordBearer(tokenUrl="token")
SessionLocal = sessionmaker(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def current_user(token: str = Depends(oauth2), db=Depends(get_db)):
    user = db.query(User).filter(User.id == jwt.decode(token, "KEY", algorithms=["HS256"])["sub"]).first()
    if user is None:
        raise HTTPException(status_code=401)
    return user
''',
        "models.py": '''from sqlalchemy import Column, Integer, String, create_engine
from sqlalchemy.orm import declarative_base

Base = declarative_base()
engine = create_engine("sqlite://")


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)


class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer)
    text = Column(String)


class Like(Base):
    __tablename__ = "likes"
    note_id = Column(Integer, primary_key=True)
    user_id = Column(Integer, primary_key=True)


class Member(Base):
    __tablename__ = "members"
    note_id = Column(Integer, primary_key=True)
    user_id = Column(Integer, primary_key=True)
''',
        "main.py": '''from fastapi import Depends, FastAPI, HTTPException

from deps import current_user, get_db
from models import Like, Member, Note

app = FastAPI()


# 열림 GET /a/notes/{note_id}
@app.get("/a/notes/{note_id}")
def a(note_id: int, db=Depends(get_db), user=Depends(current_user)):
    note = db.query(Note).filter(Note.id == note_id).first()
    liked = db.query(Like).filter(Like.note_id == note_id, Like.user_id == user.id).first() is not None
    return {"text": note.text, "liked": liked}


# 막힘 GET /b/notes/{note_id}
@app.get("/b/notes/{note_id}")
def b(note_id: int, db=Depends(get_db), user=Depends(current_user)):
    seat = db.query(Member).filter(Member.note_id == note_id, Member.user_id == user.id).first()
    if seat is None:
        raise HTTPException(status_code=404)
    note = db.query(Note).filter(Note.id == note_id).first()
    return {"text": note.text}


# 막힘 GET /c/notes/{note_id}
@app.get("/c/notes/{note_id}")
def c(note_id: int, db=Depends(get_db), user=Depends(current_user)):
    db.query(Member).filter(Member.note_id == note_id, Member.user_id == user.id).one()
    note = db.query(Note).filter(Note.id == note_id).first()
    return {"text": note.text}


# 열림 DELETE /d/notes/{note_id}
@app.delete("/d/notes/{note_id}")
def d(note_id: int, db=Depends(get_db), user=Depends(current_user)):
    db.query(Like).filter(Like.note_id == note_id, Like.user_id == user.id).delete()
    db.query(Note).filter(Note.id == note_id).delete()
    db.commit()
    return {"ok": True}
''',
    },
    "aside-django": {
        "requirements.txt": "django\n",
        "notes/urls.py": '''from django.urls import path

from . import views

urlpatterns = [
    path("a/notes/<int:pk>/", views.a),
    path("b/notes/<int:pk>/", views.b),
    path("c/notes/<int:pk>/", views.c),
    path("d/notes/<int:pk>/", views.d),
]
''',
        "notes/models.py": '''from django.conf import settings
from django.db import models


class Note(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="notes")
    text = models.TextField()


class Like(models.Model):
    note = models.ForeignKey(Note, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)


class Member(models.Model):
    note = models.ForeignKey(Note, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
''',
        "notes/views.py": '''from django.contrib.auth.decorators import login_required
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, render

from .models import Like, Member, Note


# 열림 ANY /a/notes/<int:pk>
@login_required
def a(request, pk):
    note = get_object_or_404(Note, pk=pk)
    liked = Like.objects.filter(note_id=pk, user=request.user).exists()
    return render(request, "note.html", {"note": note, "liked": liked})


# 막힘 ANY /b/notes/<int:pk>
@login_required
def b(request, pk):
    get_object_or_404(Member, note_id=pk, user=request.user)
    note = get_object_or_404(Note, pk=pk)
    return render(request, "note.html", {"note": note})


# 막힘 ANY /c/notes/<int:pk>
@login_required
def c(request, pk):
    if not Member.objects.filter(note_id=pk, user=request.user).exists():
        return HttpResponseForbidden()
    return render(request, "note.html", {"note": Note.objects.get(pk=pk)})


# 막힘 ANY /d/notes/<int:pk>
@login_required
def d(request, pk):
    seat = Member.objects.get(note_id=pk, user=request.user)
    return render(request, "note.html", {"note": Note.objects.get(pk=pk), "seat": seat})
''',
    },
    "aside-laravel": {
        "composer.json": '{"require": {"laravel/framework": "^11.0"}}\n',
        "routes/web.php": '''<?php

use App\\Http\\Controllers\\NoteController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth')->group(function () {
    Route::get('/a/notes/{id}', [NoteController::class, 'a']);
    Route::get('/b/notes/{id}', [NoteController::class, 'b']);
    Route::get('/c/notes/{id}', [NoteController::class, 'c']);
    Route::delete('/d/notes/{id}', [NoteController::class, 'd']);
});
''',
        "app/Http/Controllers/NoteController.php": '''<?php

namespace App\\Http\\Controllers;

use App\\Models\\Like;
use App\\Models\\Member;
use App\\Models\\Note;
use Illuminate\\Support\\Facades\\Auth;

class NoteController extends Controller
{
    // 열림 GET /a/notes/{id}
    public function a($id)
    {
        $note = Note::findOrFail($id);
        $liked = Like::where('note_id', $id)->where('user_id', Auth::id())->exists();
        return view('notes.show', compact('note', 'liked'));
    }

    // 막힘 GET /b/notes/{id}
    public function b($id)
    {
        Member::where('note_id', $id)->where('user_id', Auth::id())->firstOrFail();
        $note = Note::findOrFail($id);
        return view('notes.show', compact('note'));
    }

    // 막힘 GET /c/notes/{id}
    public function c($id)
    {
        $seat = Member::where('note_id', $id)->where('user_id', Auth::id())->first();
        abort_unless($seat, 403);
        return view('notes.show', ['note' => Note::findOrFail($id)]);
    }

    // 열림 DELETE /d/notes/{id}
    public function d($id)
    {
        Like::where('note_id', $id)->where('user_id', Auth::id())->delete();
        Note::where('id', $id)->delete();
        return redirect('/notes');
    }
}
''',
    },
    "aside-spring": {
        "pom.xml": "<project><artifactId>notes</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>spring-boot-starter-security</artifactId></dependency><dependency><artifactId>spring-boot-starter-data-jpa</artifactId></dependency></dependencies></project>\n",
        "src/main/java/app/SecurityConfig.java": '''package app;

import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
}
''',
        "src/main/java/app/NoteRepository.java": '''package app;

import org.springframework.data.jpa.repository.JpaRepository;

public interface NoteRepository extends JpaRepository<Note, Long> {}
''',
        "src/main/java/app/LikeRepository.java": '''package app;

import org.springframework.data.jpa.repository.JpaRepository;

public interface LikeRepository extends JpaRepository<Like, Long> {
    boolean existsByNoteIdAndUserId(Long noteId, Long userId);
}
''',
        "src/main/java/app/MemberRepository.java": '''package app;

import org.springframework.data.jpa.repository.JpaRepository;

public interface MemberRepository extends JpaRepository<Member, Long> {
    boolean existsByNoteIdAndUserId(Long noteId, Long userId);
}
''',
        "src/main/java/app/NoteService.java": '''package app;

import org.springframework.stereotype.Service;

@Service
public class NoteService {
    private final NoteRepository notes;
    private final LikeRepository likes;

    public NoteService(NoteRepository notes, LikeRepository likes) {
        this.notes = notes;
        this.likes = likes;
    }

    public NoteView view(Long id, Long me) {
        Note note = notes.findById(id).orElseThrow();
        boolean liked = likes.existsByNoteIdAndUserId(id, me);
        return new NoteView(note, liked);
    }
}
''',
        "src/main/java/app/NoteController.java": '''package app;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class NoteController {
    private final NoteRepository notes;
    private final LikeRepository likes;
    private final MemberRepository members;
    private final NoteService service;

    public NoteController(NoteRepository notes, LikeRepository likes, MemberRepository members, NoteService service) {
        this.notes = notes;
        this.likes = likes;
        this.members = members;
        this.service = service;
    }

    // 열림 GET /a/notes/{id}
    @GetMapping("/a/notes/{id}")
    public String a(@PathVariable Long id, @AuthenticationPrincipal LoginUser me, Model model) {
        model.addAttribute("note", notes.findById(id).orElseThrow());
        boolean liked = likes.existsByNoteIdAndUserId(id, me.getId());
        model.addAttribute("liked", liked);
        return "note";
    }

    // 막힘 GET /b/notes/{id}
    @GetMapping("/b/notes/{id}")
    public Note b(@PathVariable Long id, @AuthenticationPrincipal LoginUser me) {
        if (!members.existsByNoteIdAndUserId(id, me.getId())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return notes.findById(id).orElseThrow();
    }

    // 열림 GET /c/notes/{id}
    @GetMapping("/c/notes/{id}")
    public NoteView c(@PathVariable Long id, @AuthenticationPrincipal LoginUser me) {
        return service.view(id, me.getId());
    }
}
''',
    },
    "aside-rails": {
        "Gemfile": 'source "https://rubygems.org"\ngem "rails", "~> 7.1"\ngem "devise"\n',
        "config/routes.rb": '''Rails.application.routes.draw do
  get "/a/notes/:id", to: "notes#a"
  get "/b/notes/:id", to: "notes#b"
  get "/c/notes/:id", to: "notes#c"
  delete "/d/notes/:id", to: "notes#d"
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
''',
        "app/models/note.rb": '''class Note < ApplicationRecord
  belongs_to :owner, class_name: "User"
end
''',
        "app/models/like.rb": '''class Like < ApplicationRecord
  belongs_to :note
  belongs_to :user
end
''',
        "app/models/membership.rb": '''class Membership < ApplicationRecord
  belongs_to :note
  belongs_to :user
end
''',
        "app/controllers/notes_controller.rb": '''class NotesController < ApplicationController
  # 열림 GET /a/notes/{id}
  def a
    @note = Note.find(params[:id])
    @liked = Like.where(note_id: params[:id], user_id: current_user.id).exists?
    render :show
  end

  # 막힘 GET /b/notes/{id}
  def b
    Membership.find_by!(note_id: params[:id], user_id: current_user.id)
    @note = Note.find(params[:id])
    render :show
  end

  # 막힘 GET /c/notes/{id}
  def c
    seat = Membership.find_by(note_id: params[:id], user_id: current_user.id)
    return head :forbidden unless seat
    @note = Note.find(params[:id])
    render :show
  end

  # 열림 DELETE /d/notes/{id}
  def d
    Like.where(note_id: params[:id], user_id: current_user.id).delete_all
    Note.where(id: params[:id]).delete_all
    head :no_content
  end
end
''',
    },
    "aside-aspnet": {
        "App.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" /></ItemGroup></Project>\n',
        "Program.cs": '''var builder = WebApplication.CreateBuilder(args);
builder.Services.AddDbContext<AppDb>();
builder.Services.AddAuthentication().AddJwtBearer();
builder.Services.AddControllers();
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.Run();
''',
        "AppDb.cs": '''using Microsoft.EntityFrameworkCore;

public class AppDb : DbContext
{
    public DbSet<Note> Notes => Set<Note>();
    public DbSet<Like> Likes => Set<Like>();
    public DbSet<Member> Members => Set<Member>();
}
''',
        "Controllers/NotesController.cs": '''using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

[ApiController]
[Authorize]
public class NotesController : ControllerBase
{
    private readonly AppDb _db;
    public NotesController(AppDb db) => _db = db;
    private string Me => User.FindFirstValue(ClaimTypes.NameIdentifier)!;

    // 열림 GET /a/notes/{id}
    [HttpGet("/a/notes/{id}")]
    public async Task<IActionResult> A(int id)
    {
        var note = await _db.Notes.FirstOrDefaultAsync(n => n.Id == id);
        var liked = await _db.Likes.AnyAsync(l => l.NoteId == id && l.UserId == Me);
        return Ok(new { note, liked });
    }

    // 막힘 GET /b/notes/{id}
    [HttpGet("/b/notes/{id}")]
    public async Task<IActionResult> B(int id)
    {
        if (!await _db.Members.AnyAsync(m => m.NoteId == id && m.UserId == Me)) return Forbid();
        return Ok(await _db.Notes.FirstOrDefaultAsync(n => n.Id == id));
    }

    // 막힘 GET /c/notes/{id}
    [HttpGet("/c/notes/{id}")]
    public async Task<IActionResult> C(int id)
    {
        var seat = await _db.Members.FirstOrDefaultAsync(m => m.NoteId == id && m.UserId == Me);
        if (seat is null) return NotFound();
        return Ok(await _db.Notes.FirstOrDefaultAsync(n => n.Id == id));
    }
}
''',
    },
}
