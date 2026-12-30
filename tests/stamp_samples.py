"""passby_test.py 가 함께 돌리는 표본: 누가 고쳤는지 적어 두기만 하는 주소와, 꼭 닮았지만 자기 것만 고치는 주소. 저장할 값에 로그인한 사람이 들어 있다고
주인을 확인한 것은 아니다. 이 시험을 위해 지어낸 것이고, 답을 적는 법은 passby_test.py 의 첫머리와 같다."""

SRC = {
    "stamp-express": {
        "package.json": '{"name": "stamp", "dependencies": {"express": "4", "knex": "3", "sequelize": "6", "mongoose": "8", "pg": "8", "@supabase/supabase-js": "2", "@prisma/client": "5", "jsonwebtoken": "9"}}\n',
        "src/db.js": """const { Sequelize, DataTypes } = require("sequelize");
const mongoose = require("mongoose");
const { Pool } = require("pg");
const { PrismaClient } = require("@prisma/client");
const { createClient } = require("@supabase/supabase-js");
const sequelize = new Sequelize(process.env.DATABASE_URL);
exports.knex = require("knex")({ client: "pg", connection: process.env.DATABASE_URL });
exports.Note = sequelize.define("Note", { text: DataTypes.TEXT, ownerId: DataTypes.UUID, editedBy: DataTypes.UUID });
exports.Page = mongoose.model("Page", new mongoose.Schema({ text: String, owner: String, editedBy: String }));
exports.pool = new Pool();
exports.sequelize = sequelize;
exports.prisma = new PrismaClient();
exports.supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_KEY);
""",
        "src/app.js": """const express = require("express");
const jwt = require("jsonwebtoken");
const { knex, Note, Page, pool, prisma, sequelize, supabase } = require("./db");
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY); next(); } catch (e) { res.sendStatus(401); }
});

const teamsOf = async (userId) => (await prisma.member.findMany({ where: { userId } })).map((m) => m.teamId);
const addScope = (where, teams) => { where.teamId = { in: teams }; };

// 열림 PUT /a/notes/:id
app.put("/a/notes/:id", async (req, res) => {
  await knex("notes").where({ id: req.params.id }).update({ text: req.body.text, edited_by: req.user.id });
  res.sendStatus(204);
});

// 막힘 PUT /b/notes/:id
app.put("/b/notes/:id", async (req, res) => {
  await knex("notes").where({ id: req.params.id, owner_id: req.user.id }).update({ text: req.body.text, edited_by: req.user.id });
  res.sendStatus(204);
});

// 열림 PUT /c/notes/:id
app.put("/c/notes/:id", async (req, res) => {
  await Note.update({ text: req.body.text, editedBy: req.user.id }, { where: { id: req.params.id } });
  res.sendStatus(204);
});

// 막힘 PUT /d/notes/:id
app.put("/d/notes/:id", async (req, res) => {
  await Note.update({ text: req.body.text, editedBy: req.user.id }, { where: { id: req.params.id, ownerId: req.user.id } });
  res.sendStatus(204);
});

// 열림 PUT /e/pages/:id
app.put("/e/pages/:id", async (req, res) => {
  await Page.findByIdAndUpdate(req.params.id, { text: req.body.text, editedBy: req.user.id });
  res.sendStatus(204);
});

// 막힘 PUT /f/pages/:id
app.put("/f/pages/:id", async (req, res) => {
  await Page.findOneAndUpdate({ _id: req.params.id, owner: req.user.id }, { text: req.body.text, editedBy: req.user.id });
  res.sendStatus(204);
});

// 열림 PUT /g/pages/:id
app.put("/g/pages/:id", async (req, res) => {
  await Page.updateOne({ _id: req.params.id }, { $set: { text: req.body.text, editedBy: req.user.id } });
  res.sendStatus(204);
});

// 열림 PUT /h/notes/:id
app.put("/h/notes/:id", async (req, res) => {
  await pool.query("UPDATE notes SET body = $1, edited_by = $2 WHERE id = $3", [req.body.text, req.user.id, req.params.id]);
  res.sendStatus(204);
});

// 막힘 PUT /i/notes/:id
app.put("/i/notes/:id", async (req, res) => {
  await pool.query("UPDATE notes SET body = $1 WHERE id = $2 AND owner_id = $3", [req.body.text, req.params.id, req.user.id]);
  res.sendStatus(204);
});

// 열림 PUT /j/notes/:id
app.put("/j/notes/:id", async (req, res) => {
  await supabase.from("notes").update({ text: req.body.text, edited_by: req.user.id }).eq("id", req.params.id);
  res.sendStatus(204);
});

// 막힘 PUT /k/notes/:id
app.put("/k/notes/:id", async (req, res) => {
  await supabase.from("notes").update({ text: req.body.text, edited_by: req.user.id }).eq("id", req.params.id).eq("owner_id", req.user.id);
  res.sendStatus(204);
});

// 열림 PUT /l/pages/:id
app.put("/l/pages/:id", async (req, res) => {
  const page = await Page.findById(req.params.id);
  page.text = req.body.text;
  page.editedBy = req.user.id;
  await page.save();
  res.sendStatus(204);
});

// 열림 PUT /m/notes/:id
app.put("/m/notes/:id", async (req, res) => {
  const note = await prisma.note.update({
    where: { id: req.params.id },
    data: {
      text: req.body.text,
      editor: { connect: { id: req.user.id } },
    },
  });
  res.json(note);
});

// 막힘 PUT /n/notes/:id
app.put("/n/notes/:id", async (req, res) => {
  const note = await prisma.note.update({
    where: { id: req.params.id, ownerId: req.user.id },
    data: {
      text: req.body.text,
      editor: { connect: { id: req.user.id } },
    },
  });
  res.json(note);
});

// 열림 DELETE /o/notes/:id
app.delete("/o/notes/:id", async (req, res) => {
  await prisma.note.updateMany({ where: { id: req.params.id }, data: { deletedAt: new Date(), deletedBy: req.user.id } });
  res.sendStatus(204);
});

// 막힘 PUT /p/notes/:id
app.put("/p/notes/:id", async (req, res) => {
  await sequelize.query("UPDATE notes SET text = :text WHERE id = :id AND owner_id = :me", { replacements: { id: req.params.id, text: req.body.text, me: req.user.id } });
  res.sendStatus(204);
});

// 열림 PUT /q/notes/:id
app.put("/q/notes/:id", async (req, res) => {
  await sequelize.query("UPDATE notes SET text = :text, edited_by = :me WHERE id = :id", { replacements: { id: req.params.id, text: req.body.text, me: req.user.id } });
  res.sendStatus(204);
});

// 막힘 PUT /r/notes/:id
app.put("/r/notes/:id", async (req, res) => {
  const values = [req.body.text];
  values.push(req.params.id);
  values.push(req.user.id);
  await pool.query("UPDATE notes SET body = $1 WHERE id = $2 AND owner_id = $3", values);
  res.sendStatus(204);
});

// 막힘 PUT /s/notes/:id
app.put("/s/notes/:id", async (req, res) => {
  const values = {};
  values.id = req.params.id;
  values.me = req.user.id;
  values.text = req.body.text;
  await sequelize.query("UPDATE notes SET text = :text WHERE id = :id AND owner_id = :me", { replacements: values });
  res.sendStatus(204);
});

// 열림 PUT /t/notes/:id
app.put("/t/notes/:id", async (req, res) => {
  const values = [req.body.text, req.user.id, req.params.id];
  await pool.query("UPDATE notes SET body = $1, edited_by = $2 WHERE id = $3", values);
  res.sendStatus(204);
});

// 열림 GET /u/notes/:id
app.get("/u/notes/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT n.*, EXISTS (SELECT 1 FROM likes l WHERE l.note_id = n.id AND l.user_id = $1) AS liked FROM notes n WHERE n.id = $2", [req.user.id, req.params.id]);
  res.json(rows[0]);
});

// 막힘 GET /v/notes/:id
app.get("/v/notes/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT n.* FROM notes n JOIN members m ON m.team_id = n.team_id AND m.user_id = $1 WHERE n.id = $2", [req.user.id, req.params.id]);
  res.json(rows[0]);
});

// 열림 GET /w/notes/:id
app.get("/w/notes/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT n.*, l.id AS liked FROM notes n LEFT JOIN likes l ON l.note_id = n.id AND l.user_id = $1 WHERE n.id = $2", [req.user.id, req.params.id]);
  res.json(rows[0]);
});

// 막힘 GET /y/notes/:id
app.get("/y/notes/:id", async (req, res) => {
  const seat = await prisma.noteMember.findFirst({ where: { noteId: req.params.id, userId: req.user.id } });
  if (!seat) return res.sendStatus(404);
  const note = await prisma.note.findUnique({ where: { id: req.params.id } });
  res.json(note);
});

// 막힘 GET /aa/pages/:id
app.get("/aa/pages/:id", async (req, res) => {
  const filter = { _id: req.params.id };
  filter.owner = req.user.id;
  res.json(await Page.findOne(filter));
});

// 막힘 GET /bb/notes/:id
app.get("/bb/notes/:id", async (req, res) => {
  const where = { id: req.params.id };
  where.ownerId = req.user.id;
  res.json(await prisma.note.findFirst({ where }));
});

// 열림 GET /cc/pages/:id
app.get("/cc/pages/:id", async (req, res) => {
  const filter = { _id: req.params.id };
  if (req.query.mine) filter.owner = req.user.id;
  res.json(await Page.findOne(filter));
});

// 막힘 GET /dd/pages/:id
app.get("/dd/pages/:id", async (req, res) => {
  const filter = { _id: req.params.id };
  if (!req.user.staff) filter.owner = req.user.id;
  res.json(await Page.findOne(filter));
});

// 열림 GET /ee/pages/:id
app.get("/ee/pages/:id", async (req, res) => {
  const page = await Page.findOne({ _id: req.params.id });
  page.lastReader = req.user.id;
  await page.save();
  res.json({ ...page });
});

// 막힘 GET /ff/notes/:id
app.get("/ff/notes/:id", async (req, res) => {
  const where = {};
  addScope(where, await teamsOf(req.user.id));
  where.id = req.params.id;
  if (req.query.label) where.label = req.query.label;
  res.json(await prisma.note.findFirst({ where }));
});

app.listen(3000);
""",
    },
    "stamp-fastapi": {
        "requirements.txt": "fastapi\nsqlalchemy\npymongo\n",
        "app/deps.py": '''from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from jose import jwt

from .models import SessionLocal, User

oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(token: str = Depends(oauth2), db=Depends(get_db)) -> User:
    claims = jwt.decode(token, KEY, algorithms=["HS256"])
    user = db.get(User, claims["sub"])
    if user is None:
        raise HTTPException(status_code=401)
    return user
''',
        "app/models.py": '''from sqlalchemy import Column, ForeignKey, Integer, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

engine = create_engine("postgresql://db/app")
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)


class Note(Base):
    __tablename__ = "notes"
    id = Column(Integer, primary_key=True)
    owner_id = Column(Integer, ForeignKey("users.id"))
    edited_by = Column(Integer, ForeignKey("users.id"))
    text = Column(Text)
''',
        "app/main.py": '''from bson import ObjectId
from fastapi import Depends, FastAPI
from pymongo import MongoClient
from sqlalchemy import text, update

from .deps import get_current_user, get_db
from .models import Note

app = FastAPI()
mongo = MongoClient().app


# 열림 PUT /a/notes/{note_id}
@app.put("/a/notes/{note_id}")
def a(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    db.query(Note).filter(Note.id == note_id).update({"text": body["text"], "edited_by": user.id})
    db.commit()


# 막힘 PUT /b/notes/{note_id}
@app.put("/b/notes/{note_id}")
def b(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    db.query(Note).filter(Note.id == note_id, Note.owner_id == user.id).update({"text": body["text"], "edited_by": user.id})
    db.commit()


# 열림 PUT /c/notes/{note_id}
@app.put("/c/notes/{note_id}")
def c(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    db.execute(update(Note).where(Note.id == note_id).values(text=body["text"], edited_by=user.id))
    db.commit()


# 막힘 PUT /d/notes/{note_id}
@app.put("/d/notes/{note_id}")
def d(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    db.execute(update(Note).where(Note.id == note_id, Note.owner_id == user.id).values(text=body["text"], edited_by=user.id))
    db.commit()


# 열림 PUT /e/notes/{note_id}
@app.put("/e/notes/{note_id}")
def e(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    db.execute(text("UPDATE notes SET text = :t, edited_by = :me WHERE id = :id"), {"t": body["text"], "me": user.id, "id": note_id})
    db.commit()


# 막힘 PUT /f/notes/{note_id}
@app.put("/f/notes/{note_id}")
def f(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    db.execute(text("UPDATE notes SET text = :t WHERE id = :id AND owner_id = :me"), {"t": body["text"], "me": user.id, "id": note_id})
    db.commit()


# 열림 PUT /g/pages/{page_id}
@app.put("/g/pages/{page_id}")
def g(page_id: str, body: dict, user=Depends(get_current_user)):
    mongo.pages.update_one({"_id": ObjectId(page_id)}, {"$set": {"text": body["text"], "edited_by": user.id}})


# 막힘 PUT /h/pages/{page_id}
@app.put("/h/pages/{page_id}")
def h(page_id: str, body: dict, user=Depends(get_current_user)):
    mongo.pages.update_one({"_id": ObjectId(page_id), "owner": user.id}, {"$set": {"text": body["text"], "edited_by": user.id}})


# 열림 PUT /i/notes/{note_id}
@app.put("/i/notes/{note_id}")
def i(note_id: int, body: dict, db=Depends(get_db), user=Depends(get_current_user)):
    note = db.get(Note, note_id)
    note.text = body["text"]
    note.edited_by = user.id
    db.commit()
''',
    },
    "stamp-django": {
        "requirements.txt": "django\n",
        "notes/urls.py": '''from django.urls import path

from . import views

urlpatterns = [
    path("a/notes/<int:pk>/", views.a),
    path("b/notes/<int:pk>/", views.b),
    path("c/notes/<int:pk>/", views.c),
    path("d/notes/<int:pk>/", views.d),
    path("e/notes/<int:pk>/", views.e),
    path("f/notes/<int:pk>/", views.f),
    path("g/notes/<int:pk>/", views.g),
    path("h/notes/<int:pk>/", views.h),
]
''',
        "notes/models.py": '''from django.conf import settings
from django.db import models


class Note(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="notes")
    editor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="+")
    text = models.TextField()
''',
        "notes/filters.py": '''def get_filters(request):
    return {"text__contains": request.GET.get("q", "")}
''',
        "notes/views.py": '''from django.contrib.auth.decorators import login_required
from django.db import connection
from django.http import HttpResponse
from django.shortcuts import get_object_or_404

from .filters import get_filters
from .models import Note


# 열림 ANY /a/notes/<int:pk>
@login_required
def a(request, pk):
    Note.objects.filter(pk=pk).update(text=request.POST["text"], editor=request.user)
    return HttpResponse(status=204)


# 막힘 ANY /b/notes/<int:pk>
@login_required
def b(request, pk):
    Note.objects.filter(pk=pk, owner=request.user).update(text=request.POST["text"], editor=request.user)
    return HttpResponse(status=204)


# 열림 ANY /c/notes/<int:pk>
@login_required
def c(request, pk):
    note = get_object_or_404(Note, pk=pk)
    note.text = request.POST["text"]
    note.editor = request.user
    note.save()
    return HttpResponse(status=204)


# 열림 ANY /d/notes/<int:pk>
@login_required
def d(request, pk):
    with connection.cursor() as cur:
        cur.execute("UPDATE notes_note SET text = %s, editor_id = %s WHERE id = %s", [request.POST["text"], request.user.id, pk])
    return HttpResponse(status=204)


# 막힘 ANY /e/notes/<int:pk>
@login_required
def e(request, pk):
    with connection.cursor() as cur:
        cur.execute("UPDATE notes_note SET text = %s WHERE id = %s AND owner_id = %s", [request.POST["text"], pk, request.user.id])
    return HttpResponse(status=204)


# 막힘 ANY /f/notes/<int:pk>
@login_required
def f(request, pk):
    wanted = {"pk": pk}
    wanted.update({"owner": request.user})
    Note.objects.filter(**wanted).update(text=request.POST["text"])
    return HttpResponse(status=204)


# 막힘 ANY /g/notes/<int:pk>
@login_required
def g(request, pk):
    wanted = get_filters(request)
    wanted["pk"] = pk
    wanted["owner"] = request.user
    Note.objects.filter(**wanted).delete()
    return HttpResponse(status=204)


# 열림 ANY /h/notes/<int:pk>
@login_required
def h(request, pk):
    changes = {"text": request.POST["text"]}
    changes["editor"] = request.user
    Note.objects.filter(pk=pk).update(**changes)
    return HttpResponse(status=204)
''',
    },
    "stamp-laravel": {
        "composer.json": '{"require": {"laravel/framework": "^11.0"}}\n',
        "routes/api.php": '''<?php

use App\\Http\\Controllers\\NoteController;
use Illuminate\\Support\\Facades\\Route;

Route::middleware('auth:sanctum')->group(function () {
    Route::put('/a/notes/{id}', [NoteController::class, 'a']);
    Route::put('/b/notes/{id}', [NoteController::class, 'b']);
    Route::put('/c/notes/{id}', [NoteController::class, 'c']);
    Route::put('/d/notes/{id}', [NoteController::class, 'd']);
    Route::put('/e/notes/{id}', [NoteController::class, 'e']);
    Route::put('/f/notes/{id}', [NoteController::class, 'f']);
    Route::put('/g/notes/{id}', [NoteController::class, 'g']);
});
''',
        "app/Models/Note.php": '''<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Note extends Model
{
    protected $fillable = ['text', 'editor_id'];
}
''',
        "app/Http/Controllers/NoteController.php": '''<?php

namespace App\\Http\\Controllers;

use App\\Models\\Note;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Auth;
use Illuminate\\Support\\Facades\\DB;

class NoteController extends Controller
{
    // 열림 PUT /api/a/notes/{id}
    public function a(Request $request, $id)
    {
        Note::where('id', $id)->update(['text' => $request->input('text'), 'editor_id' => Auth::id()]);
        return response()->noContent();
    }

    // 막힘 PUT /api/b/notes/{id}
    public function b(Request $request, $id)
    {
        Note::where('id', $id)->where('owner_id', Auth::id())->update(['text' => $request->input('text'), 'editor_id' => Auth::id()]);
        return response()->noContent();
    }

    // 열림 PUT /api/c/notes/{id}
    public function c(Request $request, $id)
    {
        $note = Note::findOrFail($id);
        $note->text = $request->input('text');
        $note->editor_id = $request->user()->id;
        $note->save();
        return response()->noContent();
    }

    // 열림 PUT /api/d/notes/{id}
    public function d(Request $request, $id)
    {
        DB::table('notes')->where('id', $id)->update([
            'text' => $request->input('text'),
            'editor_id' => $request->user()->id,
        ]);
        return response()->noContent();
    }

    // 열림 PUT /api/e/notes/{id}
    public function e(Request $request, $id)
    {
        DB::update('update notes set text = ?, editor_id = ? where id = ?', [$request->input('text'), Auth::id(), $id]);
        return response()->noContent();
    }

    // 막힘 PUT /api/f/notes/{id}
    public function f(Request $request, $id)
    {
        DB::update('update notes set text = ? where id = ? and owner_id = ?', [$request->input('text'), $id, Auth::id()]);
        return response()->noContent();
    }

    // 열림 PUT /api/g/notes/{id}
    public function g(Request $request, $id)
    {
        Note::findOrFail($id)->fill(['text' => $request->input('text'), 'editor_id' => $request->user()->id])->save();
        return response()->noContent();
    }
}
''',
    },
    "stamp-spring": {
        "pom.xml": "<project><artifactId>stamp</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>spring-boot-starter-security</artifactId></dependency></dependencies></project>\n",
        "src/main/java/a/Note.java": '''package a;

import jakarta.persistence.*;

@Entity
public class Note {
    @Id private Long id;
    private Long ownerId;
    private Long editedBy;
    private String text;
    public Long getOwnerId() { return ownerId; }
    public void setText(String text) { this.text = text; }
    public void setEditedBy(Long editedBy) { this.editedBy = editedBy; }
}
''',
        "src/main/java/a/NoteRepository.java": '''package a;

import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface NoteRepository extends JpaRepository<Note, Long> {
    @Modifying
    @Query("update Note n set n.text = :text, n.editedBy = :me where n.id = :id")
    int edit(@Param("id") Long id, @Param("text") String text, @Param("me") Long me);

    @Modifying
    @Query("update Note n set n.text = :text, n.editedBy = :me where n.id = :id and n.ownerId = :me")
    int editMine(@Param("id") Long id, @Param("text") String text, @Param("me") Long me);
}
''',
        "src/main/java/a/NoteMapper.java": '''package a;

import org.apache.ibatis.annotations.*;

@Mapper
public interface NoteMapper {
    @Update("UPDATE notes SET text = #{text}, edited_by = #{me} WHERE id = #{id}")
    int edit(@Param("id") Long id, @Param("text") String text, @Param("me") Long me);

    @Update("UPDATE notes SET text = #{text}, edited_by = #{me} WHERE id = #{id} AND owner_id = #{me}")
    int editMine(@Param("id") Long id, @Param("text") String text, @Param("me") Long me);
}
''',
        "src/main/java/a/SecurityConfig.java": '''package a;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.anyRequest().authenticated()).httpBasic(Customizer.withDefaults()).build();
    }
}
''',
        "src/main/java/a/NoteController.java": '''package a;

import com.querydsl.jpa.impl.JPAQueryFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
public class NoteController {
    private final NoteRepository notes;
    private final NoteMapper mapper;
    private final JdbcTemplate jdbc;
    private final JPAQueryFactory query;

    public NoteController(NoteRepository notes, NoteMapper mapper, JdbcTemplate jdbc, JPAQueryFactory query) {
        this.notes = notes;
        this.mapper = mapper;
        this.jdbc = jdbc;
        this.query = query;
    }

    // 열림 PUT /a/notes/{id}
    @PutMapping("/a/notes/{id}")
    public void a(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        notes.edit(id, text, user.getId());
    }

    // 막힘 PUT /b/notes/{id}
    @PutMapping("/b/notes/{id}")
    public void b(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        notes.editMine(id, text, user.getId());
    }

    // 열림 PUT /c/notes/{id}
    @PutMapping("/c/notes/{id}")
    public void c(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        jdbc.update("UPDATE notes SET text = ?, edited_by = ? WHERE id = ?", text, user.getId(), id);
    }

    // 막힘 PUT /d/notes/{id}
    @PutMapping("/d/notes/{id}")
    public void d(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        jdbc.update("UPDATE notes SET text = ? WHERE id = ? AND owner_id = ?", text, id, user.getId());
    }

    // 열림 PUT /e/notes/{id}
    @PutMapping("/e/notes/{id}")
    public void e(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        Note found = notes.findById(id).orElseThrow();
        found.setText(text);
        found.setEditedBy(user.getId());
        notes.save(found);
    }

    // 열림 PUT /f/notes/{id}
    @PutMapping("/f/notes/{id}")
    public void f(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        query.update(QNote.note)
            .set(QNote.note.text, text)
            .set(QNote.note.editedBy, user.getId())
            .where(QNote.note.id.eq(id))
            .execute();
    }

    // 막힘 PUT /g/notes/{id}
    @PutMapping("/g/notes/{id}")
    public void g(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        query.update(QNote.note)
            .set(QNote.note.text, text)
            .set(QNote.note.editedBy, user.getId())
            .where(QNote.note.id.eq(id), QNote.note.ownerId.eq(user.getId()))
            .execute();
    }

    // 열림 PUT /h/notes/{id}
    @PutMapping("/h/notes/{id}")
    public void h(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        mapper.edit(id, text, user.getId());
    }

    // 막힘 PUT /i/notes/{id}
    @PutMapping("/i/notes/{id}")
    public void i(@PathVariable Long id, @RequestBody String text, @AuthenticationPrincipal LoginUser user) {
        mapper.editMine(id, text, user.getId());
    }
}
''',
    },
    "stamp-egov": {
        "pom.xml": "<project><artifactId>board</artifactId><dependencies><dependency><artifactId>spring-webmvc</artifactId></dependency><dependency><artifactId>mybatis-spring</artifactId></dependency></dependencies></project>\n",
        "src/main/java/egov/board/BoardVO.java": '''package egov.board;

public class BoardVO {
    private String boardId;
    private String title;
    private String regId;
    private String updId;
    public String getBoardId() { return boardId; }
    public void setBoardId(String boardId) { this.boardId = boardId; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getRegId() { return regId; }
    public void setRegId(String regId) { this.regId = regId; }
    public String getUpdId() { return updId; }
    public void setUpdId(String updId) { this.updId = updId; }
}
''',
        "src/main/java/egov/board/BoardMapper.java": '''package egov.board;

import java.util.Map;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface BoardMapper {
    int updateBoard(BoardVO vo);
    int updateMyBoard(BoardVO vo);
    int updateBoardMap(Map<String, Object> param);
    int updateMyBoardMap(Map<String, Object> param);
    int hideBoard(BoardVO vo);
    int hideMyBoard(BoardVO vo);
    BoardVO selectBoard(Map<String, Object> param);
    BoardVO selectMyBoard(Map<String, Object> param);
}
''',
        "src/main/resources/mapper/BoardMapper.xml": '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="egov.board.BoardMapper">
    <update id="updateBoard" parameterType="egov.board.BoardVO">
        UPDATE BOARD SET TITLE = #{title}, UPD_ID = #{updId}, UPD_DT = SYSDATE
        WHERE BOARD_ID = #{boardId}
    </update>
    <update id="updateMyBoard" parameterType="egov.board.BoardVO">
        UPDATE BOARD SET TITLE = #{title}, UPD_ID = #{updId}, UPD_DT = SYSDATE
        WHERE BOARD_ID = #{boardId} AND REG_ID = #{updId}
    </update>
    <update id="updateBoardMap" parameterType="map">
        UPDATE BOARD SET TITLE = #{title}, UPD_ID = #{updId}, UPD_DT = SYSDATE
        WHERE BOARD_ID = #{boardId}
    </update>
    <update id="updateMyBoardMap" parameterType="map">
        UPDATE BOARD SET TITLE = #{title}, UPD_ID = #{updId}, UPD_DT = SYSDATE
        WHERE BOARD_ID = #{boardId} AND REG_ID = #{updId}
    </update>
    <update id="hideBoard" parameterType="egov.board.BoardVO">
        UPDATE BOARD SET USE_YN = 'N', UPD_ID = #{updId}
        WHERE BOARD_ID = #{boardId}
    </update>
    <update id="hideMyBoard" parameterType="egov.board.BoardVO">
        UPDATE BOARD SET USE_YN = 'N', UPD_ID = #{updId}
        WHERE BOARD_ID = #{boardId} AND REG_ID = #{regId}
    </update>
    <select id="selectBoard" parameterType="map" resultType="egov.board.BoardVO">
        SELECT B.BOARD_ID, B.TITLE,
               (SELECT 'Y' FROM BOARD_FAV F WHERE F.BOARD_ID = B.BOARD_ID AND F.USER_ID = #{userId}) AS FAV_YN
          FROM BOARD B
         WHERE B.BOARD_ID = #{boardId}
    </select>
    <select id="selectMyBoard" parameterType="map" resultType="egov.board.BoardVO">
        SELECT B.BOARD_ID, B.TITLE,
               (SELECT 'Y' FROM BOARD_FAV F WHERE F.BOARD_ID = B.BOARD_ID AND F.USER_ID = #{userId}) AS FAV_YN
          FROM BOARD B
         WHERE B.BOARD_ID = #{boardId} AND B.REG_ID = #{userId}
    </select>
</mapper>
''',
        "src/main/java/egov/board/LoginInterceptor.java": '''package egov.board;

import javax.servlet.http.*;
import org.springframework.web.servlet.handler.HandlerInterceptorAdapter;

public class LoginInterceptor extends HandlerInterceptorAdapter {
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (request.getSession().getAttribute("loginVO") == null) {
            response.sendRedirect("/login.do");
            return false;
        }
        return true;
    }
}
''',
        "src/main/java/egov/board/WebConfig.java": '''package egov.board;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.*;

@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(new LoginInterceptor()).addPathPatterns("/**").excludePathPatterns("/login.do");
    }
}
''',
        "src/main/java/egov/board/BoardController.java": '''package egov.board;

import java.util.*;
import javax.annotation.Resource;
import javax.servlet.http.HttpSession;
import org.springframework.stereotype.Controller;
import org.springframework.ui.ModelMap;
import org.springframework.web.bind.annotation.*;

@Controller
public class BoardController {
    @Resource
    private BoardMapper boardMapper;

    // 열림 POST /a/updateBoard.do
    @RequestMapping(value = "/a/updateBoard.do", method = RequestMethod.POST)
    public String a(@ModelAttribute("boardVO") BoardVO boardVO, HttpSession session) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        boardVO.setUpdId(loginVO.getId());
        boardMapper.updateBoard(boardVO);
        return "redirect:/board/list.do";
    }

    // 막힘 POST /b/updateBoard.do
    @RequestMapping(value = "/b/updateBoard.do", method = RequestMethod.POST)
    public String b(@ModelAttribute("boardVO") BoardVO boardVO, HttpSession session) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        boardVO.setUpdId(loginVO.getId());
        boardMapper.updateMyBoard(boardVO);
        return "redirect:/board/list.do";
    }

    // 열림 POST /c/updateBoard.do
    @RequestMapping(value = "/c/updateBoard.do", method = RequestMethod.POST)
    public String c(@RequestParam("boardId") String boardId, @RequestParam("title") String title, HttpSession session) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        Map<String, Object> param = new HashMap<String, Object>();
        param.put("boardId", boardId);
        param.put("title", title);
        param.put("updId", loginVO.getId());
        boardMapper.updateBoardMap(param);
        return "redirect:/board/list.do";
    }

    // 막힘 POST /d/updateBoard.do
    @RequestMapping(value = "/d/updateBoard.do", method = RequestMethod.POST)
    public String d(@RequestParam("boardId") String boardId, @RequestParam("title") String title, HttpSession session) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        Map<String, Object> param = new HashMap<String, Object>();
        param.put("boardId", boardId);
        param.put("title", title);
        param.put("updId", loginVO.getId());
        boardMapper.updateMyBoardMap(param);
        return "redirect:/board/list.do";
    }

    // 열림 POST /e/deleteBoard.do
    @RequestMapping(value = "/e/deleteBoard.do", method = RequestMethod.POST)
    public String e(@RequestParam("boardId") String boardId, HttpSession session) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        BoardVO target = new BoardVO();
        target.setBoardId(boardId);
        target.setUpdId(loginVO.getId());
        boardMapper.hideBoard(target);
        return "redirect:/board/list.do";
    }

    // 막힘 POST /f/deleteBoard.do
    @RequestMapping(value = "/f/deleteBoard.do", method = RequestMethod.POST)
    public String f(@RequestParam("boardId") String boardId, HttpSession session) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        BoardVO target = new BoardVO();
        target.setBoardId(boardId);
        target.setRegId(loginVO.getId());
        target.setUpdId(loginVO.getId());
        boardMapper.hideMyBoard(target);
        return "redirect:/board/list.do";
    }

    // 열림 GET /g/selectBoard.do
    @RequestMapping(value = "/g/selectBoard.do", method = RequestMethod.GET)
    public String g(@RequestParam("boardId") String boardId, HttpSession session, ModelMap model) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        Map<String, Object> param = new HashMap<String, Object>();
        param.put("boardId", boardId);
        param.put("userId", loginVO.getId());
        model.addAttribute("board", boardMapper.selectBoard(param));
        return "board/view";
    }

    // 막힘 GET /h/selectBoard.do
    @RequestMapping(value = "/h/selectBoard.do", method = RequestMethod.GET)
    public String h(@RequestParam("boardId") String boardId, HttpSession session, ModelMap model) throws Exception {
        LoginVO loginVO = (LoginVO) session.getAttribute("loginVO");
        Map<String, Object> param = new HashMap<String, Object>();
        param.put("boardId", boardId);
        param.put("userId", loginVO.getId());
        model.addAttribute("board", boardMapper.selectMyBoard(param));
        return "board/view";
    }
}
''',
    },
    "stamp-aspnet": {
        "Stamp.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n',
        "Data/AppDb.cs": '''using Microsoft.EntityFrameworkCore;

namespace Stamp.Data;

public class Note { public int Id { get; set; } public string OwnerId { get; set; } = ""; public string? EditorId { get; set; } public string Text { get; set; } = ""; }

public class AppDb : DbContext
{
    public DbSet<Note> Notes => Set<Note>();
}
''',
        "Controllers/NotesController.cs": '''using System.Data;
using System.Security.Claims;
using Dapper;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Stamp.Data;

namespace Stamp.Controllers;

[ApiController]
[Authorize]
public class NotesController : ControllerBase
{
    private readonly AppDb _db;
    private readonly IDbConnection _conn;

    public NotesController(AppDb db, IDbConnection conn)
    {
        _db = db;
        _conn = conn;
    }

    // 열림 PUT /a/notes/{id}
    [HttpPut("/a/notes/{id}")]
    public async Task<IActionResult> A(int id, NoteDto dto)
    {
        var me = User.FindFirstValue(ClaimTypes.NameIdentifier);
        await _db.Notes.Where(n => n.Id == id).ExecuteUpdateAsync(s => s.SetProperty(n => n.Text, dto.Text).SetProperty(n => n.EditorId, me));
        return NoContent();
    }

    // 막힘 PUT /b/notes/{id}
    [HttpPut("/b/notes/{id}")]
    public async Task<IActionResult> B(int id, NoteDto dto)
    {
        var me = User.FindFirstValue(ClaimTypes.NameIdentifier);
        await _db.Notes.Where(n => n.Id == id && n.OwnerId == me).ExecuteUpdateAsync(s => s.SetProperty(n => n.Text, dto.Text).SetProperty(n => n.EditorId, me));
        return NoContent();
    }

    // 열림 PUT /c/notes/{id}
    [HttpPut("/c/notes/{id}")]
    public async Task<IActionResult> C(int id, NoteDto dto)
    {
        var note = await _db.Notes.FindAsync(id);
        if (note == null) return NotFound();
        note.Text = dto.Text;
        note.EditorId = User.FindFirstValue(ClaimTypes.NameIdentifier);
        await _db.SaveChangesAsync();
        return NoContent();
    }

    // 열림 PUT /d/notes/{id}
    [HttpPut("/d/notes/{id}")]
    public async Task<IActionResult> D(int id, NoteDto dto)
    {
        var me = User.FindFirstValue(ClaimTypes.NameIdentifier);
        await _conn.ExecuteAsync("UPDATE Notes SET Text = @text, EditorId = @me WHERE Id = @id", new { text = dto.Text, me, id });
        return NoContent();
    }

    // 막힘 PUT /e/notes/{id}
    [HttpPut("/e/notes/{id}")]
    public async Task<IActionResult> E(int id, NoteDto dto)
    {
        var me = User.FindFirstValue(ClaimTypes.NameIdentifier);
        await _conn.ExecuteAsync("UPDATE Notes SET Text = @text WHERE Id = @id AND OwnerId = @me", new { text = dto.Text, me, id });
        return NoContent();
    }
}

public record NoteDto(string Text);
''',
    },
    "stamp-rails": {
        "Gemfile": 'source "https://rubygems.org"\ngem "rails"\n',
        "config/routes.rb": '''Rails.application.routes.draw do
  put "/a/notes/:id", to: "notes#a"
  put "/b/notes/:id", to: "notes#b"
  put "/c/notes/:id", to: "notes#c"
  put "/d/notes/:id", to: "notes#d"
  put "/e/notes/:id", to: "notes#e"
end
''',
        "app/controllers/application_controller.rb": '''class ApplicationController < ActionController::Base
  before_action :authenticate_user!
end
''',
        "app/controllers/notes_controller.rb": '''class NotesController < ApplicationController
  # 열림 PUT /a/notes/{id}
  def a
    Note.find(params[:id]).update!(text: params[:text], editor: current_user)
    head :no_content
  end

  # 막힘 PUT /b/notes/{id}
  def b
    current_user.notes.find(params[:id]).update!(text: params[:text], editor: current_user)
    head :no_content
  end

  # 열림 PUT /c/notes/{id}
  def c
    Note.where(id: params[:id]).update_all(text: params[:text], editor_id: current_user.id)
    head :no_content
  end

  # 막힘 PUT /d/notes/{id}
  def d
    Note.where(id: params[:id], owner_id: current_user.id).update_all(text: params[:text], editor_id: current_user.id)
    head :no_content
  end

  # 열림 PUT /e/notes/{id}
  def e
    note = Note.find(params[:id])
    note.text = params[:text]
    note.editor = current_user
    note.save!
    head :no_content
  end
end
''',
        "app/models/note.rb": '''class Note < ApplicationRecord
  belongs_to :owner, class_name: "User"
  belongs_to :editor, class_name: "User", optional: true
end
''',
        "app/models/user.rb": '''class User < ApplicationRecord
  has_many :notes, foreign_key: :owner_id
end
''',
    },
    "stamp-gin": {
        "go.mod": "module example.com/stamp\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.10.0\n\tgorm.io/gorm v1.25.0\n)\n",
        "main.go": '''package main

import (
	"database/sql"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Note struct {
	ID       uint
	OwnerID  uint
	EditedBy uint
	Text     string
}

var (
	db  *gorm.DB
	raw *sql.DB
)

func RequireLogin() gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := parseToken(c.GetHeader("Authorization"))
		if err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Set("userID", id)
		c.Next()
	}
}

// 열림 PUT /a/notes/{id}
func a(c *gin.Context) {
	me := c.GetUint("userID")
	db.Model(&Note{}).Where("id = ?", c.Param("id")).Updates(map[string]any{"text": c.PostForm("text"), "edited_by": me})
	c.Status(http.StatusNoContent)
}

// 막힘 PUT /b/notes/{id}
func b(c *gin.Context) {
	me := c.GetUint("userID")
	db.Model(&Note{}).Where("id = ? AND owner_id = ?", c.Param("id"), me).Updates(map[string]any{"text": c.PostForm("text"), "edited_by": me})
	c.Status(http.StatusNoContent)
}

// 열림 PUT /c/notes/{id}
func d(c *gin.Context) {
	me := c.GetUint("userID")
	raw.Exec("UPDATE notes SET text = $1, edited_by = $2 WHERE id = $3", c.PostForm("text"), me, c.Param("id"))
	c.Status(http.StatusNoContent)
}

// 막힘 PUT /d/notes/{id}
func e(c *gin.Context) {
	me := c.GetUint("userID")
	raw.Exec("UPDATE notes SET text = $1 WHERE id = $2 AND owner_id = $3", c.PostForm("text"), c.Param("id"), me)
	c.Status(http.StatusNoContent)
}

func main() {
	r := gin.Default()
	r.Use(RequireLogin())
	r.PUT("/a/notes/:id", a)
	r.PUT("/b/notes/:id", b)
	r.PUT("/c/notes/:id", d)
	r.PUT("/d/notes/:id", e)
	r.Run()
}
''',
    },
}
